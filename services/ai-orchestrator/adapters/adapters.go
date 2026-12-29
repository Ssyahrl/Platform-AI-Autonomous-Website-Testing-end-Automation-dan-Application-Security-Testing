// Package adapters implements provider-agnostic LLM adapters (ADR-007): the
// OpenAI-compatible family (OpenAI, DeepSeek, NVIDIA Build, LM Studio, vLLM,
// generic), Gemini, Anthropic and Ollama. All network I/O goes through the
// injected orchestrator.HTTPDoer so the control plane's SSRF policy always applies.
package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

const (
	maxBody     = 1 << 20
	probePrompt = "Reply with the single word: OK"
)

// New builds the adapter for cfg.AdapterKind using doer for all HTTP traffic.
func New(cfg orch.Config, doer orch.HTTPDoer) (orch.Provider, error) {
	if doer == nil {
		return nil, errors.New("adapters: http doer is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" || strings.TrimSpace(cfg.ModelID) == "" {
		return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "base_url and model_id are required"}
	}
	b := baseAdapter{cfg: cfg, base: base, doer: doer}
	switch cfg.AdapterKind {
	case orch.KindOpenAI, orch.KindDeepSeek, orch.KindNvidiaBuild, orch.KindOpenAICompat, orch.KindLMStudio, orch.KindVLLM:
		if orch.IsCloudKind(cfg.AdapterKind) && cfg.APIKey == "" {
			return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "api key is required for this provider"}
		}
		b.base = strings.TrimSuffix(b.base, "/chat/completions")
		return &openAICompat{baseAdapter: b}, nil
	case orch.KindGemini:
		if cfg.APIKey == "" {
			return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "api key is required for this provider"}
		}
		return &gemini{baseAdapter: b}, nil
	case orch.KindAnthropic:
		if cfg.APIKey == "" {
			return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "api key is required for this provider"}
		}
		return &anthropic{baseAdapter: b}, nil
	case orch.KindOllama:
		return &ollama{baseAdapter: b}, nil
	default:
		return nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "unsupported adapter kind"}
	}
}

type baseAdapter struct {
	cfg  orch.Config
	base string
	doer orch.HTTPDoer
}

func (b baseAdapter) sanitize(s string) string { return orch.Sanitize(s, b.cfg.APIKey) }

// call executes one HTTP request and returns (status, body, error). Transport errors are
// classified into *orch.ProviderError.
func (b baseAdapter) call(ctx context.Context, method, path string, headers map[string]string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "cannot encode request"}
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base+path, body)
	if err != nil {
		return 0, nil, &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: "invalid base_url"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SENTRIQ-AIProbe/1.0")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := b.doer.Do(req)
	if err != nil {
		return 0, nil, b.classifyTransport(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, data, nil
}

func (b baseAdapter) classifyTransport(err error) error {
	var blocked *orch.ErrPolicyBlocked
	if errors.As(err, &blocked) {
		return &orch.ProviderError{Status: orch.StatusConfigInvalid, Message: b.sanitize(blocked.Error())}
	}
	var ne net.Error
	var ue *url.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) || (errors.As(err, &ue) && ue.Timeout()) {
		return &orch.ProviderError{Status: orch.StatusTimeout, Message: "connection timed out"}
	}
	return &orch.ProviderError{Status: orch.StatusUnavailable, Message: b.sanitize("provider unreachable: " + err.Error())}
}

// classifyHTTP maps a non-2xx response to a ProviderError.
func (b baseAdapter) classifyHTTP(status int, body []byte, modelStep bool) error {
	snippet := b.sanitize(string(body))
	lower := strings.ToLower(snippet)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return &orch.ProviderError{Status: orch.StatusAuthFailed, Message: fmt.Sprintf("provider rejected credentials (HTTP %d)", status)}
	case status == http.StatusNotFound || (status == http.StatusBadRequest && modelStep && strings.Contains(lower, "model")):
		return &orch.ProviderError{Status: orch.StatusInvalidModel, Message: fmt.Sprintf("model %q not available (HTTP %d)", b.cfg.ModelID, status)}
	case status == http.StatusBadRequest && (strings.Contains(lower, "api key") || strings.Contains(lower, "api_key")):
		return &orch.ProviderError{Status: orch.StatusAuthFailed, Message: "provider rejected credentials (HTTP 400)"}
	case status == http.StatusTooManyRequests || status >= 500:
		return &orch.ProviderError{Status: orch.StatusUnavailable, Message: fmt.Sprintf("provider unavailable (HTTP %d)", status)}
	default:
		return &orch.ProviderError{Status: orch.StatusUnavailable, Message: fmt.Sprintf("unexpected provider response (HTTP %d)", status)}
	}
}

func (b baseAdapter) finish(start time.Time, res orch.CheckResult) orch.CheckResult {
	res.LatencyMs = int(time.Since(start).Milliseconds())
	return res
}

func resultFromErr(err error) orch.CheckResult {
	if pe, ok := orch.AsProviderError(err); ok {
		return orch.CheckResult{Status: pe.Status, Detail: pe.Message}
	}
	return orch.CheckResult{Status: orch.StatusUnavailable, Detail: orch.Sanitize(err.Error())}
}

func temp(cfg orch.Config, req orch.ChatRequest) *float64 {
	if req.Temperature != nil {
		return req.Temperature
	}
	return cfg.Temperature
}

func probeRequest() orch.ChatRequest {
	return orch.ChatRequest{Messages: []orch.ChatMessage{{Role: "user", Content: probePrompt}}, MaxTokens: 8}
}

// ---------------- OpenAI-compatible family ----------------

type openAICompat struct{ baseAdapter }

func (a *openAICompat) headers() map[string]string {
	if a.cfg.APIKey == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + a.cfg.APIKey}
}

func (a *openAICompat) Check(ctx context.Context) orch.CheckResult {
	start := time.Now()
	res := orch.CheckResult{}
	status, body, err := a.call(ctx, http.MethodGet, "/models", a.headers(), nil)
	if err != nil {
		return a.finish(start, resultFromErr(err))
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return a.finish(start, resultFromErr(a.classifyHTTP(status, body, false)))
	}
	if status >= 200 && status < 300 {
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &list) == nil {
			for _, m := range list.Data {
				res.Models = append(res.Models, m.ID)
			}
		}
	}
	// A non-2xx /models (other than auth) is tolerated: some compatible servers lack it.
	if _, err := a.Chat(ctx, probeRequest()); err != nil {
		out := resultFromErr(err)
		out.Models = res.Models
		return a.finish(start, out)
	}
	res.Status = orch.StatusConnected
	res.Detail = "authenticated and model produced a completion"
	return a.finish(start, res)
}

func (a *openAICompat) Chat(ctx context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	msgs := make([]map[string]string, 0, len(req.Messages))
	for _, m := range req.Messages {
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	payload := map[string]any{"model": a.cfg.ModelID, "messages": msgs}
	if req.MaxTokens > 0 {
		if a.cfg.AdapterKind == orch.KindOpenAI {
			payload["max_completion_tokens"] = req.MaxTokens
		} else {
			payload["max_tokens"] = req.MaxTokens
		}
	}
	if t := temp(a.cfg, req); t != nil && a.cfg.AdapterKind != orch.KindOpenAI {
		payload["temperature"] = *t
	}
	status, body, err := a.call(ctx, http.MethodPost, "/chat/completions", a.headers(), payload)
	if err != nil {
		return orch.ChatResponse{}, err
	}
	if status < 200 || status >= 300 {
		return orch.ChatResponse{}, a.classifyHTTP(status, body, true)
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Choices) == 0 {
		return orch.ChatResponse{}, &orch.ProviderError{Status: orch.StatusUnavailable, Message: "provider returned a malformed completion payload"}
	}
	return orch.ChatResponse{Content: out.Choices[0].Message.Content, ModelID: out.Model, TokensIn: out.Usage.Prompt, TokensOut: out.Usage.Completion}, nil
}

// ---------------- Gemini ----------------

type gemini struct{ baseAdapter }

func (a *gemini) modelPath() string {
	return "/models/" + url.PathEscape(strings.TrimPrefix(a.cfg.ModelID, "models/"))
}

func (a *gemini) headers() map[string]string {
	return map[string]string{"x-goog-api-key": a.cfg.APIKey}
}

func (a *gemini) Check(ctx context.Context) orch.CheckResult {
	start := time.Now()
	status, body, err := a.call(ctx, http.MethodGet, a.modelPath(), a.headers(), nil)
	if err != nil {
		return a.finish(start, resultFromErr(err))
	}
	if status < 200 || status >= 300 {
		return a.finish(start, resultFromErr(a.classifyHTTP(status, body, true)))
	}
	if _, err := a.Chat(ctx, probeRequest()); err != nil {
		return a.finish(start, resultFromErr(err))
	}
	return a.finish(start, orch.CheckResult{Status: orch.StatusConnected, Detail: "authenticated and model produced a completion"})
}

func (a *gemini) Chat(ctx context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	contents := make([]map[string]any, 0, len(req.Messages))
	var system []string
	for _, m := range req.Messages {
		if m.Role == "system" {
			system = append(system, m.Content)
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{"role": role, "parts": []map[string]string{{"text": m.Content}}})
	}
	payload := map[string]any{"contents": contents}
	gen := map[string]any{}
	if req.MaxTokens > 0 {
		gen["maxOutputTokens"] = req.MaxTokens
	}
	if t := temp(a.cfg, req); t != nil {
		gen["temperature"] = *t
	}
	if len(gen) > 0 {
		payload["generationConfig"] = gen
	}
	if len(system) > 0 {
		payload["systemInstruction"] = map[string]any{"parts": []map[string]string{{"text": strings.Join(system, "\n")}}}
	}
	status, body, err := a.call(ctx, http.MethodPost, a.modelPath()+":generateContent", a.headers(), payload)
	if err != nil {
		return orch.ChatResponse{}, err
	}
	if status < 200 || status >= 300 {
		return orch.ChatResponse{}, a.classifyHTTP(status, body, true)
	}
	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		Usage struct {
			Prompt    int `json:"promptTokenCount"`
			Candidate int `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Candidates) == 0 {
		return orch.ChatResponse{}, &orch.ProviderError{Status: orch.StatusUnavailable, Message: "provider returned no candidates"}
	}
	var sb strings.Builder
	for _, p := range out.Candidates[0].Content.Parts {
		sb.WriteString(p.Text)
	}
	return orch.ChatResponse{Content: sb.String(), ModelID: a.cfg.ModelID, TokensIn: out.Usage.Prompt, TokensOut: out.Usage.Candidate}, nil
}

// ---------------- Anthropic ----------------

type anthropic struct{ baseAdapter }

func (a *anthropic) headers() map[string]string {
	return map[string]string{"x-api-key": a.cfg.APIKey, "anthropic-version": "2023-06-01"}
}

func (a *anthropic) Check(ctx context.Context) orch.CheckResult {
	start := time.Now()
	res := orch.CheckResult{}
	status, body, err := a.call(ctx, http.MethodGet, "/models", a.headers(), nil)
	if err != nil {
		return a.finish(start, resultFromErr(err))
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return a.finish(start, resultFromErr(a.classifyHTTP(status, body, false)))
	}
	if _, err := a.Chat(ctx, probeRequest()); err != nil {
		return a.finish(start, resultFromErr(err))
	}
	res.Status = orch.StatusConnected
	res.Detail = "authenticated and model produced a completion"
	return a.finish(start, res)
}

func (a *anthropic) Chat(ctx context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	msgs := make([]map[string]string, 0, len(req.Messages))
	var system []string
	for _, m := range req.Messages {
		if m.Role == "system" {
			system = append(system, m.Content)
			continue
		}
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 1024
	}
	payload := map[string]any{"model": a.cfg.ModelID, "max_tokens": maxTok, "messages": msgs}
	if len(system) > 0 {
		payload["system"] = strings.Join(system, "\n")
	}
	if t := temp(a.cfg, req); t != nil {
		payload["temperature"] = *t
	}
	status, body, err := a.call(ctx, http.MethodPost, "/messages", a.headers(), payload)
	if err != nil {
		return orch.ChatResponse{}, err
	}
	if status < 200 || status >= 300 {
		return orch.ChatResponse{}, a.classifyHTTP(status, body, true)
	}
	var out struct {
		Model   string `json:"model"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			In  int `json:"input_tokens"`
			Out int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Content) == 0 {
		return orch.ChatResponse{}, &orch.ProviderError{Status: orch.StatusUnavailable, Message: "provider returned a malformed message payload"}
	}
	var sb strings.Builder
	for _, c := range out.Content {
		sb.WriteString(c.Text)
	}
	return orch.ChatResponse{Content: sb.String(), ModelID: out.Model, TokensIn: out.Usage.In, TokensOut: out.Usage.Out}, nil
}

// ---------------- Ollama ----------------

type ollama struct{ baseAdapter }

func (a *ollama) Check(ctx context.Context) orch.CheckResult {
	start := time.Now()
	status, body, err := a.call(ctx, http.MethodGet, "/api/tags", nil, nil)
	if err != nil {
		return a.finish(start, resultFromErr(err))
	}
	if status < 200 || status >= 300 {
		return a.finish(start, resultFromErr(a.classifyHTTP(status, body, false)))
	}
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &tags); err != nil {
		return a.finish(start, orch.CheckResult{Status: orch.StatusUnavailable, Detail: "endpoint did not return an Ollama model list"})
	}
	res := orch.CheckResult{}
	found := false
	for _, m := range tags.Models {
		res.Models = append(res.Models, m.Name)
		if m.Name == a.cfg.ModelID || strings.TrimSuffix(m.Name, ":latest") == a.cfg.ModelID {
			found = true
		}
	}
	if !found {
		res.Status = orch.StatusInvalidModel
		res.Detail = fmt.Sprintf("model %q is not installed on this Ollama server", a.cfg.ModelID)
		return a.finish(start, res)
	}
	if _, err := a.Chat(ctx, probeRequest()); err != nil {
		out := resultFromErr(err)
		out.Models = res.Models
		return a.finish(start, out)
	}
	res.Status = orch.StatusConnected
	res.Detail = "model is installed and produced a completion"
	return a.finish(start, res)
}

func (a *ollama) Chat(ctx context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	msgs := make([]map[string]string, 0, len(req.Messages))
	for _, m := range req.Messages {
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	opts := map[string]any{}
	if req.MaxTokens > 0 {
		opts["num_predict"] = req.MaxTokens
	}
	if t := temp(a.cfg, req); t != nil {
		opts["temperature"] = *t
	}
	if a.cfg.MaxContextTokens > 0 {
		needed := orch.EstimateTokens(req.Messages) + max(req.MaxTokens, 256)
		if needed > 2048 {
			opts["num_ctx"] = min(a.cfg.MaxContextTokens, max(needed, 4096))
		}
	}
	payload := map[string]any{"model": a.cfg.ModelID, "messages": msgs, "stream": false, "options": opts}
	if req.JSONMode {
		payload["format"] = "json"
	}
	if req.DisableThinking && isOllamaThinkingModel(a.cfg.ModelID) {
		payload["think"] = false
	}
	status, body, err := a.call(ctx, http.MethodPost, "/api/chat", nil, payload)
	if err != nil {
		return orch.ChatResponse{}, err
	}
	if status < 200 || status >= 300 {
		return orch.ChatResponse{}, a.classifyHTTP(status, body, true)
	}
	var out struct {
		Model   string `json:"model"`
		Message *struct {
			Content string `json:"content"`
		} `json:"message"`
		Done      bool `json:"done"`
		PromptEv  int  `json:"prompt_eval_count"`
		EvalCount int  `json:"eval_count"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Message == nil {
		return orch.ChatResponse{}, &orch.ProviderError{Status: orch.StatusUnavailable, Message: "provider returned a malformed chat payload"}
	}
	return orch.ChatResponse{Content: out.Message.Content, ModelID: out.Model, TokensIn: out.PromptEv, TokensOut: out.EvalCount}, nil
}

func isOllamaThinkingModel(modelID string) bool {
	m := strings.ToLower(strings.TrimSpace(modelID))
	return strings.Contains(m, "qwen3") || strings.Contains(m, "deepseek-r1") || strings.Contains(m, "qwq")
}
