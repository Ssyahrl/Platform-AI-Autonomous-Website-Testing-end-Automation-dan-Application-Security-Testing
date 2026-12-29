package adapters_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/adapters"
)

func newProv(t *testing.T, kind, base, model, key string, doer orch.HTTPDoer) orch.Provider {
	t.Helper()
	if doer == nil {
		doer = http.DefaultClient
	}
	p, err := adapters.New(orch.Config{AdapterKind: kind, BaseURL: base, ModelID: model, APIKey: key, MaxContextTokens: 4096}, doer)
	if err != nil {
		t.Fatalf("New(%s): %v", kind, err)
	}
	return p
}

func TestOpenAICompatCheckClassification(t *testing.T) {
	const goodKey = "sk-test-valid-key-123456"
	var sawBadModel bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+goodKey {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			// #nosec G705 -- mock test server intentionally echoes header to verify error sanitization.
			_, _ = w.Write([]byte(`{"error":"bad key ` + r.Header.Get("Authorization") + `"}`))
			return
		}
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-good"}]}`))
		case "/v1/chat/completions":
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			if strings.Contains(string(buf[:n]), `"gpt-missing"`) {
				sawBadModel = true
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"message":"The model does not exist"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"model":"gpt-good","choices":[{"message":{"content":"OK"}}],"usage":{"prompt_tokens":5,"completion_tokens":1}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	if res := newProv(t, orch.KindOpenAI, srv.URL+"/v1", "gpt-good", goodKey, nil).Check(ctx); res.Status != orch.StatusConnected {
		t.Fatalf("expected connected, got %+v", res)
	}
	bad := newProv(t, orch.KindOpenAI, srv.URL+"/v1", "gpt-good", "sk-wrong-key-abcdefgh", nil).Check(ctx)
	if bad.Status != orch.StatusAuthFailed || strings.Contains(bad.Detail, "sk-wrong") {
		t.Fatalf("expected sanitized auth_failed, got %+v", bad)
	}
	if res := newProv(t, orch.KindOpenAI, srv.URL+"/v1", "gpt-missing", goodKey, nil).Check(ctx); res.Status != orch.StatusInvalidModel || !sawBadModel {
		t.Fatalf("expected invalid_model, got %+v", res)
	}
	if res := newProv(t, orch.KindNvidiaBuild, srv.URL+"/v1/chat/completions", "gpt-good", goodKey, nil).Check(ctx); res.Status != orch.StatusConnected {
		t.Fatalf("expected /chat/completions suffix normalized to connected, got %+v", res)
	}
}

func TestHTTP200WithoutCompletionIsNotConnected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>captive portal</html>`))
	}))
	defer srv.Close()
	res := newProv(t, orch.KindOpenAICompat, srv.URL, "m", "sk-abcdefghijklmnop", nil).Check(context.Background())
	if res.Status == orch.StatusConnected {
		t.Fatalf("HTTP 200 alone must not be treated as connected: %+v", res)
	}
}

func TestTimeoutAndUnavailable(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer slow.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if res := newProv(t, orch.KindOpenAICompat, slow.URL, "m", "sk-abcdefghijklmnop", nil).Check(ctx); res.Status != orch.StatusTimeout {
		t.Fatalf("expected timeout, got %+v", res)
	}
	if res := newProv(t, orch.KindOpenAICompat, "http://127.0.0.1:1", "m", "sk-abcdefghijklmnop", nil).Check(context.Background()); res.Status != orch.StatusUnavailable {
		t.Fatalf("expected unavailable, got %+v", res)
	}
}

func TestGeminiAnthropicOllamaProtocols(t *testing.T) {
	gem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIzaGoodKey1234567890" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"API key not valid"}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, ":generateContent") {
			_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"OK"}]}}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1}}`))
			return
		}
		_, _ = w.Write([]byte(`{"name":"models/gemini-x"}`))
	}))
	defer gem.Close()
	if r := newProv(t, orch.KindGemini, gem.URL+"/v1beta", "gemini-x", "AIzaGoodKey1234567890", nil).Check(context.Background()); r.Status != orch.StatusConnected {
		t.Fatalf("gemini: %+v", r)
	}
	if r := newProv(t, orch.KindGemini, gem.URL+"/v1beta", "gemini-x", "AIzaBadKey000000000000", nil).Check(context.Background()); r.Status != orch.StatusAuthFailed {
		t.Fatalf("gemini bad key: %+v", r)
	}

	ant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-goodkey-123456" || r.Header.Get("anthropic-version") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/messages" {
			_, _ = w.Write([]byte(`{"model":"claude-x","content":[{"text":"OK"}],"usage":{"input_tokens":4,"output_tokens":1}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer ant.Close()
	if r := newProv(t, orch.KindAnthropic, ant.URL+"/v1", "claude-x", "sk-ant-goodkey-123456", nil).Check(context.Background()); r.Status != orch.StatusConnected {
		t.Fatalf("anthropic: %+v", r)
	}

	oll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_, _ = w.Write([]byte(`{"models":[{"name":"qwen3:4b"}]}`))
		case "/api/chat":
			_, _ = w.Write([]byte(`{"model":"qwen3:4b","message":{"content":"OK"},"done":true}`))
		}
	}))
	defer oll.Close()
	if r := newProv(t, orch.KindOllama, oll.URL, "qwen3:4b", "", nil).Check(context.Background()); r.Status != orch.StatusConnected {
		t.Fatalf("ollama: %+v", r)
	}
	if r := newProv(t, orch.KindOllama, oll.URL, "not-installed:1b", "", nil).Check(context.Background()); r.Status != orch.StatusInvalidModel {
		t.Fatalf("ollama missing model: %+v", r)
	}
}

func TestNewRequiresKeyForCloudAndRedactsConfig(t *testing.T) {
	if _, err := adapters.New(orch.Config{AdapterKind: orch.KindOpenAI, BaseURL: "https://x", ModelID: "m"}, http.DefaultClient); err == nil {
		t.Fatal("expected error: cloud provider without api key")
	}
	cfg := orch.Config{ID: "1", AdapterKind: orch.KindOpenAI, APIKey: "sk-supersecretvalue1234"}
	if strings.Contains(cfg.String(), "supersecret") {
		t.Fatal("Config.String leaked API key")
	}
}

func TestOllamaJSONModeAndNonOllamaUnaffected(t *testing.T) {
	var capturedPayloads []map[string]any
	oll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode ollama payload: %v", err)
		}
		capturedPayloads = append(capturedPayloads, body)
		_, _ = w.Write([]byte(`{"model":"qwen2.5-coder:3b","message":{"content":"{\"ok\":true}"},"done":true,"prompt_eval_count":10,"eval_count":5}`))
	}))
	defer oll.Close()

	tempZero := 0.0
	prov := newProv(t, orch.KindOllama, oll.URL, "qwen2.5-coder:3b", "", nil)

	// 1. JSONMode=true emits format="json" and preserves model/messages/stream/options.
	if _, err := prov.Chat(context.Background(), orch.ChatRequest{
		Messages:    []orch.ChatMessage{{Role: "user", Content: "Return JSON"}},
		MaxTokens:   256,
		Temperature: &tempZero,
		JSONMode:    true,
	}); err != nil {
		t.Fatalf("ollama Chat JSONMode=true: %v", err)
	}
	// 2. JSONMode=false omits "format" completely.
	if _, err := prov.Chat(context.Background(), orch.ChatRequest{
		Messages: []orch.ChatMessage{{Role: "user", Content: "Say hi"}},
		JSONMode: false,
	}); err != nil {
		t.Fatalf("ollama Chat JSONMode=false: %v", err)
	}
	if len(capturedPayloads) != 2 {
		t.Fatalf("expected 2 ollama requests, got %d", len(capturedPayloads))
	}
	pJSON := capturedPayloads[0]
	if pJSON["format"] != "json" {
		t.Fatalf("expected format=json when JSONMode=true, got %#v", pJSON["format"])
	}
	if pJSON["model"] != "qwen2.5-coder:3b" || pJSON["stream"] != false {
		t.Fatalf("model/stream fields missing or altered: %#v", pJSON)
	}
	opts, ok := pJSON["options"].(map[string]any)
	if !ok || opts["num_predict"] != float64(256) || opts["temperature"] != float64(0) {
		t.Fatalf("expected options preserved (num_predict=256, temperature=0), got %#v", pJSON["options"])
	}
	if _, exists := capturedPayloads[1]["format"]; exists {
		t.Fatalf("normal completion (JSONMode=false) must NOT set format field: %#v", capturedPayloads[1])
	}

	// 3. Non-Ollama provider (openai_compat) does not receive Ollama's "format" field.
	var compatPayload map[string]any
	compat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&compatPayload); err != nil {
			t.Errorf("decode compat payload: %v", err)
		}
		_, _ = w.Write([]byte(`{"model":"gpt-compat","choices":[{"message":{"content":"{\"ok\":true}"}}]}`))
	}))
	defer compat.Close()
	cp := newProv(t, orch.KindOpenAICompat, compat.URL+"/v1", "gpt-compat", "sk-test-12345678", nil)
	if _, err := cp.Chat(context.Background(), orch.ChatRequest{
		Messages: []orch.ChatMessage{{Role: "user", Content: "Return JSON"}},
		JSONMode: true,
	}); err != nil {
		t.Fatalf("openai_compat Chat JSONMode=true: %v", err)
	}
	if _, exists := compatPayload["format"]; exists {
		t.Fatalf("non-Ollama adapter must NOT receive Ollama format field: %#v", compatPayload)
	}
}

func TestOllamaDisableThinkingOnlyForThinkingModels(t *testing.T) {
	var payloads []map[string]any
	oll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		payloads = append(payloads, body)
		_, _ = w.Write([]byte(`{"model":"ok","message":{"content":"{\"ok\":true}"},"done":true}`))
	}))
	defer oll.Close()

	// 1. qwen3:4b with DisableThinking=true MUST emit think=false.
	q3 := newProv(t, orch.KindOllama, oll.URL, "qwen3:4b", "", nil)
	if _, err := q3.Chat(context.Background(), orch.ChatRequest{
		Messages:        []orch.ChatMessage{{Role: "user", Content: "hi"}},
		JSONMode:        true,
		DisableThinking: true,
	}); err != nil {
		t.Fatalf("qwen3 DisableThinking=true: %v", err)
	}
	// 2. qwen3:4b with DisableThinking=false MUST omit think.
	if _, err := q3.Chat(context.Background(), orch.ChatRequest{
		Messages:        []orch.ChatMessage{{Role: "user", Content: "hi"}},
		DisableThinking: false,
	}); err != nil {
		t.Fatalf("qwen3 DisableThinking=false: %v", err)
	}
	// 3. non-thinking model (llama3.2:3b) with DisableThinking=true MUST omit think.
	ll := newProv(t, orch.KindOllama, oll.URL, "llama3.2:3b", "", nil)
	if _, err := ll.Chat(context.Background(), orch.ChatRequest{
		Messages:        []orch.ChatMessage{{Role: "user", Content: "hi"}},
		JSONMode:        true,
		DisableThinking: true,
	}); err != nil {
		t.Fatalf("llama3.2 DisableThinking=true: %v", err)
	}
	if len(payloads) != 3 {
		t.Fatalf("expected 3 payloads, got %d", len(payloads))
	}
	if payloads[0]["think"] != false || payloads[0]["format"] != "json" {
		t.Fatalf("expected think=false and format=json on qwen3, got %#v", payloads[0])
	}
	if _, exists := payloads[1]["think"]; exists {
		t.Fatalf("DisableThinking=false must omit think field: %#v", payloads[1])
	}
	if _, exists := payloads[2]["think"]; exists {
		t.Fatalf("non-thinking model must omit think field: %#v", payloads[2])
	}
}
