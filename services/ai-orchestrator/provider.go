// Package orchestrator defines the provider-agnostic LLM contracts of SENTRIQ's
// Hybrid AI layer (ADR-007): configuration, chat/health-check types, sanitized
// provider errors, and the HTTP transport abstraction. Concrete adapters live in
// ./adapters and the per-user Model Router + Privacy Gate in ./router.
package orchestrator

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode"
)

// Provider categories.
const (
	ProviderCloud = "cloud"
	ProviderLocal = "local"
)

// Adapter kinds supported by the platform.
const (
	KindGemini       = "gemini"
	KindOpenAI       = "openai"
	KindAnthropic    = "anthropic"
	KindDeepSeek     = "deepseek"
	KindNvidiaBuild  = "nvidia_build"
	KindOpenAICompat = "openai_compat"
	KindOllama       = "ollama"
	KindLMStudio     = "lmstudio"
	KindVLLM         = "vllm"
)

// ConnStatus is the classified result of a real provider connection test.
type ConnStatus string

// Connection test outcomes (mirrors ai_model_configs.connection_status).
const (
	StatusNotTested     ConnStatus = "not_tested"
	StatusConnected     ConnStatus = "connected"
	StatusAuthFailed    ConnStatus = "auth_failed"
	StatusInvalidModel  ConnStatus = "invalid_model"
	StatusTimeout       ConnStatus = "timeout"
	StatusUnavailable   ConnStatus = "unavailable"
	StatusConfigInvalid ConnStatus = "config_invalid"
)

// IsLocalKind reports whether kind is a local (Owner-only) adapter.
func IsLocalKind(kind string) bool {
	return kind == KindOllama || kind == KindLMStudio || kind == KindVLLM
}

// IsCloudKind reports whether kind is a cloud adapter.
func IsCloudKind(kind string) bool {
	switch kind {
	case KindGemini, KindOpenAI, KindAnthropic, KindDeepSeek, KindNvidiaBuild, KindOpenAICompat:
		return true
	}
	return false
}

// Config is a single user-owned provider configuration. APIKey holds a transient,
// decrypted secret ONLY inside the backend process and is never serialized.
type Config struct {
	ID               string
	OwnerUserID      string
	Name             string
	ProviderType     string
	AdapterKind      string
	BaseURL          string
	ModelID          string
	APIKey           string `json:"-"` // #nosec G117 -- transient decrypted secret, never serialized
	MaxContextTokens int
	Temperature      *float64
	RoutingTasks     []string
	ConnectionStatus ConnStatus
	IsDefault        bool
	IsEnabled        bool
}

// String redacts the API key.
func (c Config) String() string {
	return "Config{id:" + c.ID + ",kind:" + c.AdapterKind + ",model:" + c.ModelID + ",api_key:[REDACTED]}"
}

// GoString redacts the API key for %#v.
func (c Config) GoString() string { return c.String() }

// ChatMessage is a provider-neutral message.
type ChatMessage struct {
	Role    string // system | user | assistant
	Content string
}

// ChatRequest is a provider-neutral completion request.
type ChatRequest struct {
	Messages    []ChatMessage
	MaxTokens   int
	Temperature *float64
	// JSONMode requests native structured JSON output on adapters that support it
	// (e.g. Ollama format="json"). Callers must still enforce strict schema validation.
	JSONMode bool
	// DisableThinking asks thinking-capable local adapters (e.g. Ollama qwen3) to
	// skip extended hidden reasoning tokens for low-latency structured tasks.
	DisableThinking bool
}

// ChatResponse is a provider-neutral completion result.
type ChatResponse struct {
	Content   string
	ModelID   string
	TokensIn  int
	TokensOut int
}

// CheckResult is the outcome of a real connection test (model discovery + tiny inference).
type CheckResult struct {
	Status    ConnStatus
	LatencyMs int
	Detail    string // sanitized
	Models    []string
}

// Provider is the provider-agnostic adapter contract (ADR-007).
type Provider interface {
	// Check performs real authentication/model verification and a minimal inference.
	Check(ctx context.Context) CheckResult
	// Chat performs a completion.
	Chat(ctx context.Context, req ChatRequest) (ChatResponse, error)
}

// HTTPDoer is the only network primitive adapters may use. The control plane injects an
// SSRF-guarded implementation (Cloud policy or Owner-only Local policy).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// ErrPolicyBlocked marks a request rejected by the network egress policy (never retried).
type ErrPolicyBlocked struct{ Reason string }

// Error implements error.
func (e *ErrPolicyBlocked) Error() string { return "egress policy blocked request: " + e.Reason }

// ProviderError is a sanitized, classified provider failure.
type ProviderError struct {
	Status  ConnStatus
	Message string
}

// Error implements error.
func (e *ProviderError) Error() string { return string(e.Status) + ": " + e.Message }

// IsTransient reports whether the failure is eligible for retry/fallback.
func (e *ProviderError) IsTransient() bool {
	return e.Status == StatusTimeout || e.Status == StatusUnavailable
}

// AsProviderError extracts a *ProviderError.
func AsProviderError(err error) (*ProviderError, bool) {
	var pe *ProviderError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}

var (
	bearerPattern = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	keyPattern    = regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{12,}|nvapi-[A-Za-z0-9_-]{8,}|gsk_[A-Za-z0-9]{8,})`)
	queryKeyRe    = regexp.MustCompile(`(?i)([?&]key=)[^&\s"']+`)
)

// Sanitize removes secrets and control characters from provider diagnostics.
func Sanitize(raw string, secrets ...string) string {
	msg := strings.TrimSpace(raw)
	for _, s := range secrets {
		if t := strings.TrimSpace(s); len(t) >= 4 {
			msg = strings.ReplaceAll(msg, t, "[REDACTED]")
		}
	}
	msg = bearerPattern.ReplaceAllString(msg, "Bearer [REDACTED]")
	msg = keyPattern.ReplaceAllString(msg, "[REDACTED_KEY]")
	msg = queryKeyRe.ReplaceAllString(msg, "${1}[REDACTED]")
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 280 {
		msg = msg[:280] + "..."
	}
	return msg
}

// EstimateTokens is a conservative (len/4) token estimate used for context-limit enforcement.
func EstimateTokens(msgs []ChatMessage) int {
	n := 0
	for _, m := range msgs {
		n += len(m.Content)/4 + 4
	}
	return n
}
