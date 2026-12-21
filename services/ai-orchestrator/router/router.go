// Package router implements the per-user AI Model Router and Privacy Gate.
//
// Authorization model (BYOAI):
//   - The caller identity is supplied by the authenticated backend context, never by the client.
//   - Only configurations owned by the caller are ever loaded; there is no global key and no
//     cross-user fallback.
//   - Local AI (ollama/lmstudio/vllm) is restricted to the deployment Owner.
package router

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

// Router errors (all explicit; none fabricate a result).
var (
	ErrNoProvider        = errors.New("router: no usable AI provider configured for this user (configuration required)")
	ErrConfigNotFound    = errors.New("router: AI configuration not found")
	ErrLocalAIForbidden  = errors.New("router: Local AI is restricted to the deployment Owner")
	ErrPrivacyBlocked    = errors.New("router: privacy policy blocks cloud AI and no authorized local provider is available")
	ErrContextExceeded   = errors.New("router: prompt exceeds the configured context window")
	ErrDegradedUnavailab = errors.New("router: degraded_unavailable: AI providers are unreachable")
)

// Caller is the authenticated principal resolved server-side.
type Caller struct {
	UserID  string
	IsOwner bool
}

// Store loads ONLY the given user's configurations (secrets decrypted in-process).
type Store interface {
	ListEnabled(ctx context.Context, userID string) ([]orch.Config, error)
	Get(ctx context.Context, userID, configID string) (orch.Config, error)
}

// ProviderFactory builds an adapter for cfg using the correct egress policy for its category.
type ProviderFactory func(cfg orch.Config) (orch.Provider, error)

// Selection describes which configuration to use.
type Selection struct {
	ConfigID     string // explicit; no fallback when set
	Task         string // optional routing task filter
	Confidential bool   // target_scopes.privacy_level == confidential
}

// Usage is recorded per completion (no secrets, no prompt content).
type Usage struct {
	ConfigID    string
	AdapterKind string
	ModelID     string
	TokensIn    int
	TokensOut   int
	Degraded    bool
}

// Router resolves and executes provider calls on behalf of an authenticated user.
type Router struct {
	store    Store
	factory  ProviderFactory
	recorder func(Caller, Usage)
}

// New constructs a Router.
func New(store Store, factory ProviderFactory, recorder func(Caller, Usage)) (*Router, error) {
	if store == nil || factory == nil {
		return nil, errors.New("router: store and factory are required")
	}
	return &Router{store: store, factory: factory, recorder: recorder}, nil
}

func eligible(c orch.Config, caller Caller, sel Selection) bool {
	if c.OwnerUserID != caller.UserID || !c.IsEnabled {
		return false
	}
	if c.ProviderType == orch.ProviderLocal && !caller.IsOwner {
		return false
	}
	if sel.Confidential && c.ProviderType != orch.ProviderLocal {
		return false
	}
	if sel.Task != "" && len(c.RoutingTasks) > 0 {
		ok := false
		for _, t := range c.RoutingTasks {
			if t == sel.Task {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Candidates returns the ordered, authorized configurations for the caller.
func (r *Router) Candidates(ctx context.Context, caller Caller, sel Selection) ([]orch.Config, error) {
	if caller.UserID == "" {
		return nil, ErrNoProvider
	}
	if sel.ConfigID != "" {
		c, err := r.store.Get(ctx, caller.UserID, sel.ConfigID)
		if err != nil {
			return nil, ErrConfigNotFound
		}
		if c.OwnerUserID != caller.UserID {
			return nil, ErrConfigNotFound
		}
		if c.ProviderType == orch.ProviderLocal && !caller.IsOwner {
			return nil, ErrLocalAIForbidden
		}
		if !c.IsEnabled {
			return nil, ErrNoProvider
		}
		if sel.Confidential && c.ProviderType != orch.ProviderLocal {
			return nil, ErrPrivacyBlocked
		}
		return []orch.Config{c}, nil
	}

	all, err := r.store.ListEnabled(ctx, caller.UserID)
	if err != nil {
		return nil, fmt.Errorf("router: load configurations: %w", err)
	}
	out := make([]orch.Config, 0, len(all))
	cloudSkipped := false
	for _, c := range all {
		if sel.Confidential && c.ProviderType != orch.ProviderLocal {
			cloudSkipped = true
		}
		if eligible(c, caller, sel) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		if cloudSkipped {
			return nil, ErrPrivacyBlocked
		}
		return nil, ErrNoProvider
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		return out[i].ConnectionStatus == orch.StatusConnected && out[j].ConnectionStatus != orch.StatusConnected
	})
	return out, nil
}

// Complete selects an authorized provider and executes the request. Fallback only walks the
// caller's OWN eligible configurations and only for transient failures when no explicit
// ConfigID was requested.
func (r *Router) Complete(ctx context.Context, caller Caller, sel Selection, req orch.ChatRequest) (orch.ChatResponse, Usage, error) {
	cands, err := r.Candidates(ctx, caller, sel)
	if err != nil {
		return orch.ChatResponse{}, Usage{}, err
	}
	var lastErr error
	for i, cfg := range cands {
		prepared, err := prepare(cfg, req)
		if err != nil {
			lastErr = err
			if sel.ConfigID != "" {
				return orch.ChatResponse{}, Usage{}, err
			}
			continue
		}
		prov, err := r.factory(cfg)
		if err != nil {
			lastErr = err
			if sel.ConfigID != "" {
				return orch.ChatResponse{}, Usage{}, err
			}
			continue
		}
		resp, err := prov.Chat(ctx, prepared)
		if err == nil {
			u := Usage{ConfigID: cfg.ID, AdapterKind: cfg.AdapterKind, ModelID: cfg.ModelID, TokensIn: resp.TokensIn, TokensOut: resp.TokensOut, Degraded: i > 0}
			if r.recorder != nil {
				r.recorder(caller, u)
			}
			return resp, u, nil
		}
		lastErr = err
		pe, ok := orch.AsProviderError(err)
		if sel.ConfigID != "" || !ok || !pe.IsTransient() {
			return orch.ChatResponse{}, Usage{}, err
		}
	}
	if errors.Is(lastErr, ErrPrivacyBlocked) || errors.Is(lastErr, ErrContextExceeded) {
		return orch.ChatResponse{}, Usage{}, lastErr
	}
	if lastErr != nil {
		return orch.ChatResponse{}, Usage{}, fmt.Errorf("%w: %v", ErrDegradedUnavailab, lastErr)
	}
	return orch.ChatResponse{}, Usage{}, ErrNoProvider
}

func prepare(cfg orch.Config, req orch.ChatRequest) (orch.ChatRequest, error) {
	msgs := req.Messages
	if cfg.ProviderType == orch.ProviderCloud {
		msgs = RedactMessages(msgs)
		if ContainsHighEntropySecret(msgs) {
			return req, ErrPrivacyBlocked
		}
	}
	if cfg.MaxContextTokens > 0 && orch.EstimateTokens(msgs) > cfg.MaxContextTokens {
		return req, ErrContextExceeded
	}
	out := req
	out.Messages = msgs
	return out, nil
}

var (
	redactPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`),
		regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|nvapi-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`),
		regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+`),
	}
	privateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
)

// RedactMessages is the Privacy Gate sanitizer applied before any cloud egress.
func RedactMessages(in []orch.ChatMessage) []orch.ChatMessage {
	out := make([]orch.ChatMessage, len(in))
	for i, m := range in {
		c := m.Content
		for _, p := range redactPatterns {
			c = p.ReplaceAllString(c, "[REDACTED]")
		}
		out[i] = orch.ChatMessage{Role: m.Role, Content: c}
	}
	return out
}

// ContainsHighEntropySecret fails closed for private key material that must never reach a cloud provider.
func ContainsHighEntropySecret(msgs []orch.ChatMessage) bool {
	for _, m := range msgs {
		if privateKeyRe.MatchString(m.Content) || strings.Contains(m.Content, "AWS_SECRET_ACCESS_KEY") {
			return true
		}
	}
	return false
}
