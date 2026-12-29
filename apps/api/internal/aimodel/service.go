package aimodel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/adapters"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

const (
	// connectionCheckTimeout bounds TestConnection probes safely under the 30s REST RequestTimeout/WriteTimeout
	// so timeout results are classified, persisted, and returned as TestAIModelResponse instead of failing DB writes.
	connectionCheckTimeout = 20 * time.Second
	adapterHTTPTimeout     = 45 * time.Second
	testPersistenceReserve = 5 * time.Second
)

// AuditRecorder appends immutable audit records inside or outside an active transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	Record(ctx context.Context, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ServiceOption customizes optional Service dependencies (such as DNS resolvers or test HTTP transports).
type ServiceOption func(*Service)

// WithResolver overrides the DNS resolver used by Cloud and Local AI SSRF clients.
func WithResolver(r ssrf.Resolver) ServiceOption {
	return func(s *Service) {
		if r != nil {
			s.resolver = r
		}
	}
}

// WithDefaultOllamaURL sets the default base URL populated when an Owner creates an Ollama profile with an empty base_url.
func WithDefaultOllamaURL(u string) ServiceOption {
	return func(s *Service) {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			s.defaultOllamaURL = trimmed
		}
	}
}

// WithCloudDoerForTest overrides outbound HTTP transport for Cloud AI adapters in unit/integration tests
// while preserving URL policy validation on Create/Update.
func WithCloudDoerForTest(d orch.HTTPDoer) ServiceOption {
	return func(s *Service) {
		s.cloudDoerOverride = d
	}
}

// WithCloudEgressProxy configures an explicit egress proxy (and optional proxy-only mode)
// for Cloud AI provider HTTP connections.
func WithCloudEgressProxy(proxyURL string, requireProxy bool) ServiceOption {
	return func(s *Service) {
		s.cloudProxyURL = strings.TrimSpace(proxyURL)
		s.cloudRequireProxy = requireProxy
	}
}

// WithCloudAllowedHosts configures optional hostname allowlisting for Cloud AI connections.
func WithCloudAllowedHosts(hosts []string) ServiceOption {
	return func(s *Service) {
		s.cloudAllowedHosts = append([]string(nil), hosts...)
	}
}

// WithCheckTimeoutForTest overrides the probe timeout used by TestConnection in tests.
func WithCheckTimeoutForTest(d time.Duration) ServiceOption {
	return func(s *Service) {
		if d > 0 {
			s.checkTimeout = d
		}
	}
}

// WithLocalHTTPTimeout configures the HTTP client request timeout for local AI adapters
// (e.g. Ollama cold-load, model switching, and inference), clamped defensively to [1s, 120s].
func WithLocalHTTPTimeout(d time.Duration) ServiceOption {
	return func(s *Service) {
		if d <= 0 {
			return
		}
		if d < time.Second {
			d = time.Second
		}
		if d > 120*time.Second {
			d = 120 * time.Second
		}
		s.localHTTPTimeout = d
	}
}

// Service coordinates per-user BYOAI configuration CRUD, vault encryption, real connection checks,
// and per-user Model Router execution.
type Service struct {
	db                *sql.DB
	repo              *Repository
	audit             AuditRecorder
	vault             *crypto.Vault
	ipPolicy          ssrf.IPPolicy
	localAIPolicy     ssrf.LocalAIPolicy
	resolver          ssrf.Resolver
	defaultOllamaURL  string
	cloudProxyURL     string
	cloudRequireProxy bool
	cloudAllowedHosts []string
	cloudDoerOverride orch.HTTPDoer
	checkTimeout      time.Duration
	localHTTPTimeout  time.Duration
	router            *router.Router
}

// NewService constructs a validated BYOAI Service and wires the per-user AI Model Router.
func NewService(
	db *sql.DB,
	repo *Repository,
	audit AuditRecorder,
	vault *crypto.Vault,
	ipPolicy ssrf.IPPolicy,
	localAIPolicy ssrf.LocalAIPolicy,
	opts ...ServiceOption,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("aimodel: repository must not be nil")
	}
	if audit == nil {
		return nil, errors.New("aimodel: audit recorder must not be nil")
	}
	if vault == nil {
		return nil, errors.New("aimodel: credential vault must not be nil")
	}

	svc := &Service{
		db:               db,
		repo:             repo,
		audit:            audit,
		vault:            vault,
		ipPolicy:         ipPolicy,
		localAIPolicy:    localAIPolicy,
		resolver:         ssrf.StdResolver{},
		defaultOllamaURL: "http://127.0.0.1:11434",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}

	rt, err := router.New(
		&routerStore{svc: svc},
		svc.buildAdapterForRouter,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("init AI model router: %w", err)
	}
	svc.router = rt
	return svc, nil
}

// LookupOwner resolves owner_user_id for middleware.RequireResourceOwner checks.
func (s *Service) LookupOwner(ctx context.Context, configID string) (string, error) {
	return s.repo.GetOwner(ctx, configID)
}

// List returns all AI configurations belonging strictly to principal.UserID.
// Configurations belonging to any other user (including the Owner) are never returned.
func (s *Service) List(ctx context.Context, principal Principal) ([]Config, error) {
	if strings.TrimSpace(principal.UserID) == "" {
		return nil, ErrForbidden
	}
	items, err := s.repo.ListByOwner(ctx, principal.UserID)
	if err != nil {
		return nil, err
	}
	if !principal.IsOwner {
		// Defense-in-depth filter: non-Owner users can never receive local AI records.
		filtered := make([]Config, 0, len(items))
		for _, item := range items {
			if item.ProviderType != orch.ProviderLocal && !orch.IsLocalKind(item.AdapterKind) {
				filtered = append(filtered, item)
			}
		}
		return filtered, nil
	}
	return items, nil
}

// Create validates, encrypts, and stores a new AI provider configuration owned by principal.UserID.
func (s *Service) Create(ctx context.Context, principal Principal, input CreateInput) (Config, error) {
	if strings.TrimSpace(principal.UserID) == "" {
		return Config{}, ErrForbidden
	}

	name, err := validateName(input.Name)
	if err != nil {
		return Config{}, err
	}
	adapterKind, providerType, err := validateAdapterAndType(input.AdapterKind, input.ProviderType)
	if err != nil {
		return Config{}, err
	}
	if providerType == orch.ProviderLocal && !principal.IsOwner {
		return Config{}, ErrLocalAIForbidden
	}

	rawBaseURL := strings.TrimSpace(input.BaseURL)
	if rawBaseURL == "" {
		rawBaseURL = DefaultBaseURL(adapterKind, s.defaultOllamaURL)
	}
	canonURL, err := s.validateProviderBaseURL(providerType, rawBaseURL)
	if err != nil {
		return Config{}, err
	}

	modelID, err := validateModelID(input.ModelID)
	if err != nil {
		return Config{}, err
	}
	maxCtx, err := validateContextTokens(input.MaxContextTokens)
	if err != nil {
		return Config{}, err
	}
	temp, err := validateTemperature(input.Temperature)
	if err != nil {
		return Config{}, err
	}
	tasks, err := validateRoutingTasks(input.RoutingTasks)
	if err != nil {
		return Config{}, err
	}

	rawKey := strings.TrimSpace(input.APIKey)
	if len(rawKey) > maxAPIKeyLen {
		return Config{}, &ValidationError{
			Field:   "api_key",
			Code:    "INVALID_API_KEY",
			Message: "api_key exceeds maximum allowed length",
		}
	}
	if providerType == orch.ProviderCloud && rawKey == "" {
		return Config{}, &ValidationError{
			Field:   "api_key",
			Code:    "API_KEY_REQUIRED",
			Message: "api_key is required for cloud AI providers",
		}
	}

	isDefault := input.IsDefault != nil && *input.IsDefault
	isEnabled := true
	if input.IsEnabled != nil {
		isEnabled = *input.IsEnabled
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Config{}, fmt.Errorf("begin create ai_model_config tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	configID, err := s.repo.NewUUIDTx(ctx, tx)
	if err != nil {
		return Config{}, err
	}

	var (
		keyEnc    []byte
		keyNonce  []byte
		keyMasked *string
	)
	if rawKey != "" {
		keyBuf := []byte(rawKey)
		enc, nonce, encErr := s.vault.Encrypt(keyBuf, crypto.AADContext{
			Table:     crypto.TableAIModelConfigs,
			RecordID:  configID,
			ProjectID: principal.UserID,
		})
		crypto.ZeroBytes(keyBuf)
		if encErr != nil {
			return Config{}, fmt.Errorf("encrypt ai_model_config api_key: %w", encErr)
		}
		keyEnc = enc
		keyNonce = nonce
		masked := MaskAPIKey(rawKey)
		keyMasked = &masked
	}

	if isDefault {
		if err := s.repo.ClearOtherDefaultsTx(ctx, tx, principal.UserID, configID); err != nil {
			return Config{}, err
		}
	}

	created, err := s.repo.insertTx(ctx, tx, insertParams{
		id:               configID,
		ownerUserID:      principal.UserID,
		name:             name,
		providerType:     providerType,
		adapterKind:      adapterKind,
		baseURL:          canonURL,
		modelID:          modelID,
		apiKeyEncrypted:  keyEnc,
		apiKeyNonce:      keyNonce,
		apiKeyMasked:     keyMasked,
		maxContextTokens: maxCtx,
		temperature:      temp,
		routingTasks:     tasks,
		isDefault:        isDefault,
		isEnabled:        isEnabled,
	})
	if err != nil {
		return Config{}, err
	}

	actorID := principal.UserID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    principal.ActorIP,
		EventType:  "ai_model_config.created",
		EntityType: "ai_model_config",
		EntityID:   created.ID,
		Metadata: map[string]any{
			"name":          created.Name,
			"provider_type": created.ProviderType,
			"adapter_kind":  created.AdapterKind,
			"model_id":      created.ModelID,
			"has_api_key":   created.HasAPIKey,
			"is_default":    created.IsDefault,
			"is_enabled":    created.IsEnabled,
		},
	}); err != nil {
		return Config{}, fmt.Errorf("record ai_model_config.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Config{}, fmt.Errorf("commit create ai_model_config tx: %w", err)
	}
	return created, nil
}

// Update modifies a user-owned AI configuration. Empty or omitted api_key retains the existing encrypted key
// unless ClearAPIKey is explicitly set (allowed only for Local AI configurations where API keys are optional).
func (s *Service) Update(ctx context.Context, principal Principal, configID string, input UpdateInput) (Config, error) {
	if strings.TrimSpace(principal.UserID) == "" {
		return Config{}, ErrForbidden
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Config{}, fmt.Errorf("begin update ai_model_config tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stored, err := s.repo.GetStoredForUpdateTx(ctx, tx, configID)
	if err != nil {
		return Config{}, err
	}
	if stored.Config.OwnerUserID != principal.UserID {
		return Config{}, ErrForbidden
	}
	if (stored.Config.ProviderType == orch.ProviderLocal || orch.IsLocalKind(stored.Config.AdapterKind)) && !principal.IsOwner {
		return Config{}, ErrLocalAIForbidden
	}

	name := stored.Config.Name
	if input.Name != nil {
		name, err = validateName(*input.Name)
		if err != nil {
			return Config{}, err
		}
	}

	baseURL := stored.Config.BaseURL
	resetTestStatus := false
	if input.BaseURL != nil {
		rawURL := strings.TrimSpace(*input.BaseURL)
		if rawURL == "" {
			rawURL = DefaultBaseURL(stored.Config.AdapterKind, s.defaultOllamaURL)
		}
		canonURL, urlErr := s.validateProviderBaseURL(stored.Config.ProviderType, rawURL)
		if urlErr != nil {
			return Config{}, urlErr
		}
		if canonURL != stored.Config.BaseURL {
			resetTestStatus = true
		}
		baseURL = canonURL
	}

	modelID := stored.Config.ModelID
	if input.ModelID != nil {
		validatedModel, modErr := validateModelID(*input.ModelID)
		if modErr != nil {
			return Config{}, modErr
		}
		if validatedModel != stored.Config.ModelID {
			resetTestStatus = true
		}
		modelID = validatedModel
	}

	maxCtx := stored.Config.MaxContextTokens
	if input.MaxContextTokens != nil {
		maxCtx, err = validateContextTokens(input.MaxContextTokens)
		if err != nil {
			return Config{}, err
		}
	}

	temp := stored.Config.Temperature
	if input.ClearTemperature {
		temp = nil
	} else if input.Temperature != nil {
		temp, err = validateTemperature(input.Temperature)
		if err != nil {
			return Config{}, err
		}
	}

	tasks := stored.Config.RoutingTasks
	if input.RoutingTasks != nil {
		tasks, err = validateRoutingTasks(*input.RoutingTasks)
		if err != nil {
			return Config{}, err
		}
	}

	keyEnc := stored.APIKeyEncrypted
	keyNonce := stored.APIKeyNonce
	keyMasked := stored.Config.APIKeyMasked
	keyRotated := false

	newRawKey := ""
	if input.APIKey != nil {
		newRawKey = strings.TrimSpace(*input.APIKey)
	}
	if len(newRawKey) > maxAPIKeyLen {
		return Config{}, &ValidationError{
			Field:   "api_key",
			Code:    "INVALID_API_KEY",
			Message: "api_key exceeds maximum allowed length",
		}
	}

	switch {
	case newRawKey != "":
		keyBuf := []byte(newRawKey)
		enc, nonce, encErr := s.vault.Encrypt(keyBuf, crypto.AADContext{
			Table:     crypto.TableAIModelConfigs,
			RecordID:  stored.Config.ID,
			ProjectID: principal.UserID,
		})
		crypto.ZeroBytes(keyBuf)
		if encErr != nil {
			return Config{}, fmt.Errorf("encrypt replacement ai_model_config api_key: %w", encErr)
		}
		keyEnc = enc
		keyNonce = nonce
		masked := MaskAPIKey(newRawKey)
		keyMasked = &masked
		keyRotated = true
		resetTestStatus = true
	case input.ClearAPIKey:
		if stored.Config.ProviderType == orch.ProviderCloud {
			return Config{}, &ValidationError{
				Field:   "clear_api_key",
				Code:    "API_KEY_REQUIRED",
				Message: "cloud AI providers require an API key; supply a replacement key or delete the configuration",
			}
		}
		keyEnc = nil
		keyNonce = nil
		keyMasked = nil
		keyRotated = true
		resetTestStatus = true
	default:
		// Empty or omitted api_key retains the existing encrypted credential untouched.
	}

	isDefault := stored.Config.IsDefault
	if input.IsDefault != nil {
		isDefault = *input.IsDefault
	}
	isEnabled := stored.Config.IsEnabled
	if input.IsEnabled != nil {
		isEnabled = *input.IsEnabled
	}

	if isDefault && !stored.Config.IsDefault {
		if err := s.repo.ClearOtherDefaultsTx(ctx, tx, principal.UserID, stored.Config.ID); err != nil {
			return Config{}, err
		}
	}

	connStatus := stored.Config.ConnectionStatus
	lastLatency := stored.Config.LastLatencyMs
	lastErr := stored.Config.LastError
	lastTested := stored.Config.LastTestedAt
	if resetTestStatus {
		connStatus = string(orch.StatusNotTested)
		lastLatency = nil
		lastErr = nil
		lastTested = nil
	}

	updated, err := s.repo.updateTx(ctx, tx, updateParams{
		id:               stored.Config.ID,
		ownerUserID:      principal.UserID,
		name:             name,
		baseURL:          baseURL,
		modelID:          modelID,
		apiKeyEncrypted:  keyEnc,
		apiKeyNonce:      keyNonce,
		apiKeyMasked:     keyMasked,
		maxContextTokens: maxCtx,
		temperature:      temp,
		routingTasks:     tasks,
		connectionStatus: connStatus,
		lastLatencyMs:    lastLatency,
		lastError:        lastErr,
		lastTestedAt:     lastTested,
		isDefault:        isDefault,
		isEnabled:        isEnabled,
	})
	if err != nil {
		return Config{}, err
	}

	actorID := principal.UserID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    principal.ActorIP,
		EventType:  "ai_model_config.updated",
		EntityType: "ai_model_config",
		EntityID:   updated.ID,
		Metadata: map[string]any{
			"name":        updated.Name,
			"model_id":    updated.ModelID,
			"is_default":  updated.IsDefault,
			"is_enabled":  updated.IsEnabled,
			"key_rotated": keyRotated,
		},
	}); err != nil {
		return Config{}, fmt.Errorf("record ai_model_config.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Config{}, fmt.Errorf("commit update ai_model_config tx: %w", err)
	}
	return updated, nil
}

// Delete removes a user-owned AI configuration and records an immutable audit event.
func (s *Service) Delete(ctx context.Context, principal Principal, configID string) error {
	if strings.TrimSpace(principal.UserID) == "" {
		return ErrForbidden
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete ai_model_config tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stored, err := s.repo.GetStoredForUpdateTx(ctx, tx, configID)
	if err != nil {
		return err
	}
	if stored.Config.OwnerUserID != principal.UserID {
		return ErrForbidden
	}

	if err := s.repo.DeleteTx(ctx, tx, stored.Config.ID, principal.UserID); err != nil {
		return err
	}

	actorID := principal.UserID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    principal.ActorIP,
		EventType:  "ai_model_config.deleted",
		EntityType: "ai_model_config",
		EntityID:   stored.Config.ID,
		Metadata: map[string]any{
			"name":          stored.Config.Name,
			"provider_type": stored.Config.ProviderType,
			"adapter_kind":  stored.Config.AdapterKind,
		},
	}); err != nil {
		return fmt.Errorf("record ai_model_config.deleted audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete ai_model_config tx: %w", err)
	}
	return nil
}

// TestConnection performs a real SSRF-guarded authentication, model lookup, and completion probe
// against the configured provider and persists the sanitized status.
func (s *Service) TestConnection(ctx context.Context, principal Principal, configID string) (TestConnectionResult, error) {
	if strings.TrimSpace(principal.UserID) == "" {
		return TestConnectionResult{}, ErrForbidden
	}

	ownerID, err := s.repo.GetOwner(ctx, configID)
	if err != nil {
		return TestConnectionResult{}, err
	}
	if ownerID != principal.UserID {
		return TestConnectionResult{}, ErrForbidden
	}

	stored, err := s.repo.GetStoredByOwner(ctx, principal.UserID, configID)
	if err != nil {
		return TestConnectionResult{}, err
	}
	if (stored.Config.ProviderType == orch.ProviderLocal || orch.IsLocalKind(stored.Config.AdapterKind)) && !principal.IsOwner {
		return TestConnectionResult{}, ErrLocalAIForbidden
	}

	orchCfg, wipe, err := s.decryptToOrchestratorConfig(principal.UserID, stored)
	defer wipe()

	now := time.Now().UTC()
	var checkRes orch.CheckResult
	if err != nil {
		checkRes = orch.CheckResult{
			Status:    orch.StatusConfigInvalid,
			LatencyMs: 0,
			Detail:    "stored credential decryption failed",
		}
	} else {
		prov, buildErr := s.buildAdapter(principal.IsOwner, orchCfg)
		if buildErr != nil {
			if pe, ok := orch.AsProviderError(buildErr); ok {
				checkRes = orch.CheckResult{Status: pe.Status, Detail: orch.Sanitize(pe.Message, orchCfg.APIKey)}
			} else {
				checkRes = orch.CheckResult{Status: orch.StatusConfigInvalid, Detail: orch.Sanitize(buildErr.Error(), orchCfg.APIKey)}
			}
		} else {
			probeTimeout := computeProbeTimeout(ctx, s.probeTimeout(), testPersistenceReserve)
			checkCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			checkRes = prov.Check(checkCtx)
			cancel()
			checkRes.Detail = orch.Sanitize(checkRes.Detail, orchCfg.APIKey)
			if err := ctx.Err(); err != nil {
				return TestConnectionResult{}, err
			}
		}
	}

	var lastErrPtr *string
	if checkRes.Status != orch.StatusConnected {
		sanitized := checkRes.Detail
		if sanitized == "" {
			sanitized = "provider connection test failed"
		}
		lastErrPtr = &sanitized
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TestConnectionResult{}, fmt.Errorf("begin test_connection status tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	updated, err := s.repo.UpdateTestStatusTx(
		ctx,
		tx,
		stored.Config.ID,
		principal.UserID,
		string(checkRes.Status),
		checkRes.LatencyMs,
		lastErrPtr,
		now,
	)
	if err != nil {
		return TestConnectionResult{}, err
	}

	actorID := principal.UserID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    principal.ActorIP,
		EventType:  "ai_model_config.tested",
		EntityType: "ai_model_config",
		EntityID:   updated.ID,
		Metadata: map[string]any{
			"provider_type":     updated.ProviderType,
			"adapter_kind":      updated.AdapterKind,
			"model_id":          updated.ModelID,
			"connection_status": updated.ConnectionStatus,
			"latency_ms":        checkRes.LatencyMs,
		},
	}); err != nil {
		return TestConnectionResult{}, fmt.Errorf("record ai_model_config.tested audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return TestConnectionResult{}, fmt.Errorf("commit test_connection status tx: %w", err)
	}

	models := checkRes.Models
	if models == nil {
		models = []string{}
	}
	return TestConnectionResult{
		Config:          updated,
		Status:          string(checkRes.Status),
		LatencyMs:       checkRes.LatencyMs,
		Detail:          checkRes.Detail,
		AvailableModels: models,
		TestedAt:        now,
	}, nil
}

// Complete executes an AI completion strictly through the caller's own authorized configurations
// via the AI Model Router and Privacy Gate. Background jobs must pass the originating user's Principal.
func (s *Service) Complete(
	ctx context.Context,
	principal Principal,
	sel router.Selection,
	req orch.ChatRequest,
) (orch.ChatResponse, router.Usage, error) {
	if strings.TrimSpace(principal.UserID) == "" {
		return orch.ChatResponse{}, router.Usage{}, router.ErrNoProvider
	}
	caller := router.Caller{
		UserID:  principal.UserID,
		IsOwner: principal.IsOwner,
	}
	resp, usage, err := s.router.Complete(ctx, caller, sel, req)
	if err != nil {
		return orch.ChatResponse{}, router.Usage{}, err
	}

	actorID := principal.UserID
	_, _ = s.audit.Record(ctx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    principal.ActorIP,
		EventType:  "ai_router.completed",
		EntityType: "ai_model_config",
		EntityID:   usage.ConfigID,
		Metadata: map[string]any{
			"adapter_kind": usage.AdapterKind,
			"model_id":     usage.ModelID,
			"tokens_in":    usage.TokensIn,
			"tokens_out":   usage.TokensOut,
			"degraded":     usage.Degraded,
		},
	})
	return resp, usage, nil
}

func (s *Service) validateProviderBaseURL(providerType, rawURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" || len(trimmed) > maxBaseURLLen {
		return "", &ValidationError{
			Field:   "base_url",
			Code:    "INVALID_BASE_URL",
			Message: "base_url is required and must not exceed 512 characters",
		}
	}

	if providerType == orch.ProviderLocal {
		canon, err := ssrf.ValidateLocalAIURL(trimmed, s.localAIPolicy)
		if err != nil {
			var polErr *ssrf.PolicyError
			if errors.As(err, &polErr) {
				return "", &ValidationError{
					Field:   "base_url",
					Code:    polErr.ReasonCode,
					Message: polErr.Message,
				}
			}
			return "", &ValidationError{
				Field:   "base_url",
				Code:    "LOCAL_AI_URL_INVALID",
				Message: "local AI base_url violated endpoint security policy",
			}
		}
		return strings.TrimRight(canon.CanonicalURL, "/"), nil
	}

	canon, err := ssrf.ValidateCloudAIURL(trimmed, s.ipPolicy)
	if err != nil {
		var polErr *ssrf.PolicyError
		if errors.As(err, &polErr) {
			return "", &ValidationError{
				Field:   "base_url",
				Code:    polErr.ReasonCode,
				Message: polErr.Message,
			}
		}
		return "", &ValidationError{
			Field:   "base_url",
			Code:    "CLOUD_AI_URL_INVALID",
			Message: "cloud AI base_url must be a public HTTPS URL",
		}
	}
	return strings.TrimRight(canon.CanonicalURL, "/"), nil
}

func (s *Service) decryptToOrchestratorConfig(userID string, stored StoredConfig) (orch.Config, func(), error) {
	out := orch.Config{
		ID:               stored.Config.ID,
		OwnerUserID:      stored.Config.OwnerUserID,
		Name:             stored.Config.Name,
		ProviderType:     stored.Config.ProviderType,
		AdapterKind:      stored.Config.AdapterKind,
		BaseURL:          stored.Config.BaseURL,
		ModelID:          stored.Config.ModelID,
		MaxContextTokens: stored.Config.MaxContextTokens,
		Temperature:      stored.Config.Temperature,
		RoutingTasks:     stored.Config.RoutingTasks,
		ConnectionStatus: orch.ConnStatus(stored.Config.ConnectionStatus),
		IsDefault:        stored.Config.IsDefault,
		IsEnabled:        stored.Config.IsEnabled,
	}
	if len(stored.APIKeyEncrypted) == 0 {
		return out, func() {}, nil
	}
	plain, err := s.vault.Decrypt(stored.APIKeyEncrypted, stored.APIKeyNonce, crypto.AADContext{
		Table:     crypto.TableAIModelConfigs,
		RecordID:  stored.Config.ID,
		ProjectID: userID,
	})
	if err != nil {
		return orch.Config{}, func() {}, err
	}
	out.APIKey = string(plain)
	return out, func() { crypto.ZeroBytes(plain) }, nil
}

func (s *Service) probeTimeout() time.Duration {
	if s.checkTimeout > 0 {
		return s.checkTimeout
	}
	return connectionCheckTimeout
}

// computeProbeTimeout clamps the provider check budget below the remaining HTTP context deadline
// so DB status persistence and response serialization finish cleanly inside the request timeout.
func computeProbeTimeout(ctx context.Context, base, reserve time.Duration) time.Duration {
	if base <= 0 {
		base = connectionCheckTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > reserve {
			if budget := remaining - reserve; budget < base {
				return budget
			}
		}
	}
	return base
}

func (s *Service) buildAdapterForRouter(cfg orch.Config) (orch.Provider, error) {
	// Router already verified Caller.IsOwner before calling factory for ProviderLocal,
	// and we still apply the dedicated Local vs Cloud SSRF transport here.
	return s.buildAdapter(cfg.ProviderType == orch.ProviderLocal, cfg)
}

// IsLocalSelection reports whether the first eligible provider candidate for principal+sel
// is a local AI provider (without invoking the provider or decrypting secrets).
func (s *Service) IsLocalSelection(ctx context.Context, principal Principal, sel router.Selection) (bool, bool) {
	if s == nil || s.router == nil || strings.TrimSpace(principal.UserID) == "" {
		return false, false
	}
	cands, err := s.router.Candidates(ctx, router.Caller{
		UserID:  principal.UserID,
		IsOwner: principal.IsOwner,
	}, sel)
	if err != nil || len(cands) == 0 {
		return false, false
	}
	return cands[0].ProviderType == orch.ProviderLocal || orch.IsLocalKind(cands[0].AdapterKind), true
}

func (s *Service) buildAdapter(allowLocal bool, cfg orch.Config) (orch.Provider, error) {
	if cfg.ProviderType == orch.ProviderLocal || orch.IsLocalKind(cfg.AdapterKind) {
		if !allowLocal {
			return nil, ErrLocalAIForbidden
		}
		localTimeout := s.localHTTPTimeout
		if localTimeout <= 0 {
			localTimeout = adapterHTTPTimeout
		}
		localClient, err := ssrf.NewLocalAIHTTPClient(ssrf.LocalAIClientConfig{
			Policy:         s.localAIPolicy,
			Resolver:       s.resolver,
			RequestTimeout: localTimeout,
		})
		if err != nil {
			return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "failed to initialize local AI HTTP client"}
		}
		return adapters.New(cfg, &ssrfDoer{inner: localClient})
	}

	if s.cloudDoerOverride != nil {
		return adapters.New(cfg, s.cloudDoerOverride)
	}
	cloudClient, err := ssrf.NewCloudAIHTTPClient(ssrf.ClientConfig{
		Policy:         s.ipPolicy,
		Resolver:       s.resolver,
		AllowedHosts:   s.cloudAllowedHosts,
		ProxyURL:       s.cloudProxyURL,
		RequireProxy:   s.cloudRequireProxy,
		RequestTimeout: adapterHTTPTimeout,
	})
	if err != nil {
		var polErr *ssrf.PolicyError
		if errors.As(err, &polErr) {
			return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "egress policy blocked cloud AI client: " + polErr.ActionableCode()}
		}
		return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "failed to initialize cloud AI HTTP client"}
	}
	return adapters.New(cfg, &ssrfDoer{inner: cloudClient})
}

type ssrfDoer struct {
	inner orch.HTTPDoer
}

func (d *ssrfDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := d.inner.Do(req)
	if err != nil {
		var polErr *ssrf.PolicyError
		if errors.As(err, &polErr) && polErr.Kind != ssrf.KindDialFailed && polErr.Kind != ssrf.KindTimeout && polErr.Kind != ssrf.KindDNSResolution {
			return nil, &orch.ErrPolicyBlocked{Reason: polErr.ActionableCode()}
		}
		return nil, err
	}
	return resp, nil
}

type routerStore struct {
	svc *Service
}

func (rs *routerStore) ListEnabled(ctx context.Context, userID string) ([]orch.Config, error) {
	storedList, err := rs.svc.repo.ListEnabledStoredByOwner(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]orch.Config, 0, len(storedList))
	for _, st := range storedList {
		if st.Config.OwnerUserID != userID {
			continue
		}
		cfg, wipe, decErr := rs.svc.decryptToOrchestratorConfig(userID, st)
		if decErr != nil {
			continue
		}
		wipe()
		out = append(out, cfg)
	}
	return out, nil
}

func (rs *routerStore) Get(ctx context.Context, userID, configID string) (orch.Config, error) {
	st, err := rs.svc.repo.GetStoredByOwner(ctx, userID, configID)
	if err != nil {
		return orch.Config{}, err
	}
	if st.Config.OwnerUserID != userID {
		return orch.Config{}, ErrForbidden
	}
	cfg, wipe, err := rs.svc.decryptToOrchestratorConfig(userID, st)
	if err != nil {
		return orch.Config{}, err
	}
	wipe()
	return cfg, nil
}
