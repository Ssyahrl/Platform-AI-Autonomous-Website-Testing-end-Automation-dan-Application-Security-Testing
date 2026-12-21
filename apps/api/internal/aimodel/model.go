// Package aimodel implements per-user BYOAI configuration, AES-256-GCM API key
// encryption, Owner-only Local AI enforcement, real provider connection testing,
// and per-user Model Router integration.
package aimodel

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

const (
	minNameLen       = 1
	maxNameLen       = 100
	maxModelIDLen    = 120
	maxBaseURLLen    = 512
	maxAPIKeyLen     = 4096
	minContextTokens = 512
	maxContextTokens = 2000000
	defaultCtxTokens = 8192
)

var (
	// ErrNilDB indicates a nil *sql.DB dependency.
	ErrNilDB = errors.New("aimodel: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx transaction handle.
	ErrNilTx = errors.New("aimodel: transaction handle must not be nil")
	// ErrNotFound indicates the requested AI model configuration does not exist.
	ErrNotFound = errors.New("aimodel: configuration not found")
	// ErrForbidden indicates the caller does not own the requested AI model configuration.
	ErrForbidden = errors.New("aimodel: access to configuration is forbidden")
	// ErrLocalAIForbidden indicates a non-Owner user attempted to create, access, test, or run Local AI.
	ErrLocalAIForbidden = errors.New("aimodel: local AI providers are restricted exclusively to the deployment owner")
	// ErrDuplicateName indicates the user already owns a configuration with the same profile name.
	ErrDuplicateName = errors.New("aimodel: profile name already exists for this user")

	allowedRoutingTasks = map[string]struct{}{
		"assistant_chat":    {},
		"test_planning":     {},
		"result_analysis":   {},
		"source_audit":      {},
		"report_generation": {},
	}
)

// ValidationError classifies deterministic 422 input/policy failures without leaking secrets.
type ValidationError struct {
	Field   string
	Code    string
	Message string
}

// Error formats the validation message safely.
func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// Principal identifies the server-authenticated caller executing an AI configuration or router operation.
type Principal struct {
	UserID  string
	IsOwner bool
	ActorIP *string
}

// Config represents a single user-owned AI provider configuration with secrets redacted.
type Config struct {
	ID               string     `json:"id"`
	OwnerUserID      string     `json:"-"`
	Name             string     `json:"name"`
	ProviderType     string     `json:"provider_type"`
	AdapterKind      string     `json:"adapter_kind"`
	BaseURL          string     `json:"base_url"`
	ModelID          string     `json:"model_id"`
	HasAPIKey        bool       `json:"has_api_key"`
	APIKeyMasked     *string    `json:"api_key_masked"`
	MaxContextTokens int        `json:"max_context_tokens"`
	Temperature      *float64   `json:"temperature"`
	RoutingTasks     []string   `json:"routing_tasks"`
	ConnectionStatus string     `json:"connection_status"`
	LastLatencyMs    *int       `json:"last_latency_ms"`
	LastError        *string    `json:"last_error"`
	LastTestedAt     *time.Time `json:"last_tested_at"`
	IsDefault        bool       `json:"is_default"`
	IsEnabled        bool       `json:"is_enabled"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// StoredConfig pairs Config metadata with raw encrypted vault bytes (never serialized to JSON).
type StoredConfig struct {
	Config          Config
	APIKeyEncrypted []byte `json:"-"` // #nosec G117 -- encrypted vault ciphertext, never serialized
	APIKeyNonce     []byte `json:"-"` // #nosec G117 -- AES-GCM nonce, never serialized
}

// CreateInput captures validated user input when registering an AI provider profile.
type CreateInput struct {
	Name             string
	ProviderType     string
	AdapterKind      string
	BaseURL          string
	ModelID          string
	APIKey           string `json:"-"` // #nosec G117 -- transient plaintext input, encrypted immediately
	MaxContextTokens *int
	Temperature      *float64
	RoutingTasks     []string
	IsDefault        *bool
	IsEnabled        *bool
}

// UpdateInput captures partial updates to an existing user-owned AI provider profile.
type UpdateInput struct {
	Name             *string
	BaseURL          *string
	ModelID          *string
	APIKey           *string `json:"-"` // #nosec G117 -- transient optional replacement key; nil/empty retains existing key
	ClearAPIKey      bool
	MaxContextTokens *int
	Temperature      *float64
	ClearTemperature bool
	RoutingTasks     *[]string
	IsDefault        *bool
	IsEnabled        *bool
}

// TestConnectionResult describes the persisted outcome of a real provider connection check.
type TestConnectionResult struct {
	Config          Config    `json:"config"`
	Status          string    `json:"status"`
	LatencyMs       int       `json:"latency_ms"`
	Detail          string    `json:"detail"`
	AvailableModels []string  `json:"available_models"`
	TestedAt        time.Time `json:"tested_at"`
}

// DefaultBaseURL returns the official default endpoint for known adapters when omitted by the user.
func DefaultBaseURL(adapterKind, configuredOllamaURL string) string {
	switch adapterKind {
	case orch.KindOpenAI:
		return "https://api.openai.com/v1"
	case orch.KindGemini:
		return "https://generativelanguage.googleapis.com/v1beta"
	case orch.KindAnthropic:
		return "https://api.anthropic.com/v1"
	case orch.KindDeepSeek:
		return "https://api.deepseek.com/v1"
	case orch.KindNvidiaBuild:
		return "https://integrate.api.nvidia.com/v1"
	case orch.KindOllama:
		if trimmed := strings.TrimSpace(configuredOllamaURL); trimmed != "" {
			return trimmed
		}
		return "http://127.0.0.1:11434"
	case orch.KindLMStudio:
		return "http://127.0.0.1:1234/v1"
	case orch.KindVLLM:
		return "http://127.0.0.1:8000/v1"
	default:
		return ""
	}
}

// MaskAPIKey produces a non-reversible display mask (e.g. "****9a1f") without revealing prefixes or short secrets.
func MaskAPIKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) < 8 {
		return "********"
	}
	return "****" + string(runes[len(runes)-4:])
}

func validateName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < minNameLen || n > maxNameLen {
		return "", &ValidationError{
			Field:   "name",
			Code:    "INVALID_NAME",
			Message: fmt.Sprintf("profile name must be between %d and %d characters", minNameLen, maxNameLen),
		}
	}
	return trimmed, nil
}

func validateModelID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < 1 || n > maxModelIDLen {
		return "", &ValidationError{
			Field:   "model_id",
			Code:    "INVALID_MODEL_ID",
			Message: fmt.Sprintf("model_id is required and must not exceed %d characters", maxModelIDLen),
		}
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", &ValidationError{
			Field:   "model_id",
			Code:    "INVALID_MODEL_ID",
			Message: "model_id must not contain whitespace",
		}
	}
	return trimmed, nil
}

func validateAdapterAndType(rawKind, rawType string) (string, string, error) {
	kind := strings.ToLower(strings.TrimSpace(rawKind))
	var expectedType string
	switch {
	case orch.IsCloudKind(kind):
		expectedType = orch.ProviderCloud
	case orch.IsLocalKind(kind):
		expectedType = orch.ProviderLocal
	default:
		return "", "", &ValidationError{
			Field:   "adapter_kind",
			Code:    "INVALID_ADAPTER_KIND",
			Message: "adapter_kind must be one of: gemini, openai, anthropic, deepseek, nvidia_build, openai_compat, ollama, lmstudio, vllm",
		}
	}

	provType := strings.ToLower(strings.TrimSpace(rawType))
	if provType == "" {
		provType = expectedType
	}
	if provType != expectedType {
		return "", "", &ValidationError{
			Field:   "provider_type",
			Code:    "PROVIDER_TYPE_MISMATCH",
			Message: fmt.Sprintf("adapter_kind %q requires provider_type %q", kind, expectedType),
		}
	}
	return kind, provType, nil
}

func validateContextTokens(v *int) (int, error) {
	if v == nil {
		return defaultCtxTokens, nil
	}
	if *v < minContextTokens || *v > maxContextTokens {
		return 0, &ValidationError{
			Field:   "max_context_tokens",
			Code:    "INVALID_CONTEXT_TOKENS",
			Message: fmt.Sprintf("max_context_tokens must be between %d and %d", minContextTokens, maxContextTokens),
		}
	}
	return *v, nil
}

func validateTemperature(v *float64) (*float64, error) {
	if v == nil {
		return nil, nil
	}
	val := *v
	if val < 0 || val > 2 {
		return nil, &ValidationError{
			Field:   "temperature",
			Code:    "INVALID_TEMPERATURE",
			Message: "temperature must be between 0.0 and 2.0",
		}
	}
	rounded := float64(int(val*100+0.5)) / 100
	return &rounded, nil
}

func validateRoutingTasks(tasks []string) ([]string, error) {
	if len(tasks) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(tasks))
	out := make([]string, 0, len(tasks))
	for _, raw := range tasks {
		t := strings.ToLower(strings.TrimSpace(raw))
		if _, ok := allowedRoutingTasks[t]; !ok {
			return nil, &ValidationError{
				Field:   "routing_tasks",
				Code:    "INVALID_ROUTING_TASK",
				Message: fmt.Sprintf("unsupported routing task %q", raw),
			}
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out, nil
}
