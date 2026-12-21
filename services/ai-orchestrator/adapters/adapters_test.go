package adapters_test

import (
	"context"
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
