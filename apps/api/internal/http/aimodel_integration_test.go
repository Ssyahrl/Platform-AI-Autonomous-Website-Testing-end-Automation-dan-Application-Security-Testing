package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/aimodel"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(req *http.Request) (*http.Response, error) {
	return f(req)
}

func (h *authTestHarness) withAIModelOptions(t *testing.T, opts ...aimodel.ServiceOption) {
	t.Helper()
	aiSvc, err := aimodel.NewService(h.db, h.aiModelRepo, h.auditSvc, h.vault, h.targetPolicy, h.localAIPolicy, opts...)
	if err != nil {
		t.Fatalf("reinit aimodel service: %v", err)
	}
	aiHandler := handlers.NewAIModelHandler(aiSvc, h.logger)
	h.aiModelSvc = aiSvc
	h.aiModelHandler = aiHandler
	h.router = httpapi.NewRouterWithDeps(h.cfg, h.logger, httpapi.Dependencies{
		DB:                   h.db,
		AuthSvc:              h.authSvc,
		AuthHandler:          h.authHandler,
		AuditHandler:         h.auditHandler,
		ProjectHandler:       h.projHandler,
		TargetHandler:        h.targetHandler,
		ScopeHandler:         h.scopeHandler,
		TargetAccountHandler: h.targetAccountHandler,
		AIModelHandler:       aiHandler,
	})
}

func TestBYOAISecurityScenariosAndPerUserIsolation(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	// Owner is CLI-seeded first user (is_owner=true). Invited QA Engineers are provisioned (is_owner=false).
	owner, ownerCookie := seedAndLoginQAUser(t, h, "byoai-owner@sentriq.local", "Deployment Owner", true, "")
	userA, cookieA := seedAndLoginQAUser(t, h, "byoai-qa-a@sentriq.local", "Invited QA A", false, owner.ID)
	userB, cookieB := seedAndLoginQAUser(t, h, "byoai-qa-b@sentriq.local", "Invited QA B", false, owner.ID)
	userNoKey, cookieNoKey := seedAndLoginQAUser(t, h, "byoai-qa-nokey@sentriq.local", "Invited QA NoKey", false, owner.ID)

	if !owner.IsOwner || userA.IsOwner || userB.IsOwner || userNoKey.IsOwner {
		t.Fatalf("unexpected is_owner flags: owner=%v userA=%v userB=%v", owner.IsOwner, userA.IsOwner, userB.IsOwner)
	}

	// Verify GET /api/v1/auth/me exposes accurate is_owner flag for frontend gating.
	meOwnerRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/auth/me", "", ownerCookie, "")
	if meOwnerRec.Code != http.StatusOK || !strings.Contains(meOwnerRec.Body.String(), `"is_owner":true`) {
		t.Fatalf("expected owner /auth/me is_owner=true, got %d %s", meOwnerRec.Code, meOwnerRec.Body.String())
	}
	meARec := doAuthRequest(t, h, http.MethodGet, "/api/v1/auth/me", "", cookieA, "")
	if meARec.Code != http.StatusOK || !strings.Contains(meARec.Body.String(), `"is_owner":false`) {
		t.Fatalf("expected invited QA /auth/me is_owner=false, got %d %s", meARec.Code, meARec.Body.String())
	}

	ownerCloudKey := "nvapi-" + randomAuthCredential(t, "ownercloud")
	qaACloudKey := "sk-" + randomAuthCredential(t, "qaacloudkey")
	qaARotatedKey := "sk-" + randomAuthCredential(t, "qaarotated")
	qaBCloudKey := "AIza" + randomAuthCredential(t, "qabgemini")

	// Inject deterministic Cloud HTTP transport verifying real completion & auth header handling without hitting external internet.
	failUserB := false
	h.withAIModelOptions(t, aimodel.WithCloudDoerForTest(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "generativelanguage.googleapis.com") {
			if failUserB {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"upstream overloaded"}}`)),
					Header:     make(http.Header),
				}, nil
			}
			keyHdr := req.Header.Get("x-goog-api-key")
			if keyHdr != qaBCloudKey {
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"invalid key ` + keyHdr + `"}}`)),
					Header:     make(http.Header),
				}, nil
			}
			if strings.HasSuffix(req.URL.Path, "/models") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"models":[{"name":"models/gemini-2.5-flash"}]}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"candidates":[{"content":{"parts":[{"text":"OK-GEMINI"}]}}],"usageMetadata":{"promptTokenCount":6,"candidatesTokenCount":2}}`)),
				Header:     make(http.Header),
			}, nil
		}

		authHdr := req.Header.Get("Authorization")
		validKeys := map[string]string{
			"Bearer " + ownerCloudKey: "OK-OWNER-NVIDIA",
			"Bearer " + qaACloudKey:   "OK-QAA-OPENAI",
			"Bearer " + qaARotatedKey: "OK-QAA-ROTATED",
		}
		reply, ok := validKeys[authHdr]
		if !ok {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"invalid bearer ` + authHdr + `"}}`)),
				Header:     make(http.Header),
			}, nil
		}
		if strings.HasSuffix(req.URL.Path, "/models") {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"data":[{"id":"meta/llama-3.3-70b-instruct"},{"id":"gpt-4o-mini"}]}`)),
				Header:     make(http.Header),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(fmt.Sprintf(`{"model":"gpt-4o-mini","choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":8,"completion_tokens":3}}`, reply))),
			Header:     make(http.Header),
		}, nil
	})))

	// Scenario 1: Owner creates Cloud AI config (NVIDIA Build) -> Allowed (201).
	ownerCloudRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", fmt.Sprintf(`{
		"name": "Owner NVIDIA Build",
		"provider_type": "cloud",
		"adapter_kind": "nvidia_build",
		"model_id": "meta/llama-3.3-70b-instruct",
		"api_key": %q,
		"max_context_tokens": 32768,
		"temperature": 0.2,
		"is_default": false
	}`, ownerCloudKey), ownerCookie, origin)
	if ownerCloudRec.Code != http.StatusCreated {
		t.Fatalf("Owner create Cloud AI = %d, body=%s", ownerCloudRec.Code, ownerCloudRec.Body.String())
	}
	var ownerCloudDTO handlers.AIModelConfigDTO
	if err := json.Unmarshal(ownerCloudRec.Body.Bytes(), &ownerCloudDTO); err != nil {
		t.Fatalf("unmarshal ownerCloudDTO: %v", err)
	}
	if ownerCloudDTO.BaseURL != "https://integrate.api.nvidia.com/v1" || !ownerCloudDTO.HasAPIKey {
		t.Fatalf("unexpected ownerCloudDTO: %+v", ownerCloudDTO)
	}

	// Scenario 2: Owner creates Local AI config (Ollama) -> Allowed (201).
	ownerLocalRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", `{
		"name": "Owner Local Ollama",
		"provider_type": "local",
		"adapter_kind": "ollama",
		"base_url": "http://127.0.0.1:11434",
		"model_id": "qwen2.5-coder:3b",
		"max_context_tokens": 16384,
		"is_default": true
	}`, ownerCookie, origin)
	if ownerLocalRec.Code != http.StatusCreated {
		t.Fatalf("Owner create Local AI = %d, body=%s", ownerLocalRec.Code, ownerLocalRec.Body.String())
	}
	var ownerLocalDTO handlers.AIModelConfigDTO
	if err := json.Unmarshal(ownerLocalRec.Body.Bytes(), &ownerLocalDTO); err != nil {
		t.Fatalf("unmarshal ownerLocalDTO: %v", err)
	}

	// Scenario 3: Invited QA Engineer creates Cloud AI config -> Allowed (201).
	// Notice User A can also set is_default=true and use the same profile name as Owner without collision!
	qaACloudRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", fmt.Sprintf(`{
		"name": "Owner NVIDIA Build",
		"provider_type": "cloud",
		"adapter_kind": "openai",
		"model_id": "gpt-4o-mini",
		"api_key": %q,
		"is_default": true
	}`, qaACloudKey), cookieA, origin)
	if qaACloudRec.Code != http.StatusCreated {
		t.Fatalf("QA A create Cloud AI = %d, body=%s", qaACloudRec.Code, qaACloudRec.Body.String())
	}
	var qaACloudDTO handlers.AIModelConfigDTO
	if err := json.Unmarshal(qaACloudRec.Body.Bytes(), &qaACloudDTO); err != nil {
		t.Fatalf("unmarshal qaACloudDTO: %v", err)
	}

	qaBCloudRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", fmt.Sprintf(`{
		"name": "QA B Gemini",
		"provider_type": "cloud",
		"adapter_kind": "gemini",
		"model_id": "gemini-2.5-flash",
		"api_key": %q,
		"is_default": true
	}`, qaBCloudKey), cookieB, origin)
	if qaBCloudRec.Code != http.StatusCreated {
		t.Fatalf("QA B create Cloud AI = %d, body=%s", qaBCloudRec.Code, qaBCloudRec.Body.String())
	}
	var qaBCloudDTO handlers.AIModelConfigDTO
	if err := json.Unmarshal(qaBCloudRec.Body.Bytes(), &qaBCloudDTO); err != nil {
		t.Fatalf("unmarshal qaBCloudDTO: %v", err)
	}

	// Scenario 4: Invited QA Engineer creates Local AI config (ollama, lmstudio, vllm) -> Rejected (403).
	for _, localBody := range []string{
		`{"name":"Illegal Ollama","provider_type":"local","adapter_kind":"ollama","base_url":"http://127.0.0.1:11434","model_id":"qwen2.5-coder:3b"}`,
		`{"name":"Illegal LMStudio","adapter_kind":"lmstudio","base_url":"http://127.0.0.1:1234/v1","model_id":"local-m"}`,
		`{"name":"Illegal vLLM","adapter_kind":"vllm","base_url":"http://127.0.0.1:8000/v1","model_id":"local-vllm"}`,
	} {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", localBody, cookieA, origin)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Invited QA create Local AI = %d, want 403; body=%s", rec.Code, rec.Body.String())
		}
	}

	// SSRF protection checks on Cloud & Local base_url:
	for _, badCloud := range []string{
		fmt.Sprintf(`{"name":"HTTP Cloud","adapter_kind":"openai_compat","base_url":"http://api.openai.com/v1","model_id":"m","api_key":%q}`, qaACloudKey),
		fmt.Sprintf(`{"name":"Loopback Cloud","adapter_kind":"openai_compat","base_url":"https://127.0.0.1:11434/v1","model_id":"m","api_key":%q}`, qaACloudKey),
		fmt.Sprintf(`{"name":"Metadata Cloud","adapter_kind":"openai_compat","base_url":"https://169.254.169.254/v1","model_id":"m","api_key":%q}`, qaACloudKey),
	} {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", badCloud, cookieA, origin)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("SSRF Cloud URL = %d, want 422; body=%s", rec.Code, rec.Body.String())
		}
	}
	for _, badLocal := range []string{
		`{"name":"Bad Local LAN","adapter_kind":"ollama","base_url":"http://192.168.1.99:11434","model_id":"m"}`,
		`{"name":"Bad Local PG Port","adapter_kind":"ollama","base_url":"http://127.0.0.1:5433","model_id":"m"}`,
		`{"name":"Bad Local Metadata","adapter_kind":"ollama","base_url":"http://169.254.169.254:11434","model_id":"m"}`,
	} {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", badLocal, ownerCookie, origin)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("SSRF Local URL = %d, want 422; body=%s", rec.Code, rec.Body.String())
		}
	}

	// List isolation: User A ONLY sees User A's config (never Owner Local/Cloud or User B).
	listARec := doAuthRequest(t, h, http.MethodGet, "/api/v1/settings/ai-models", "", cookieA, "")
	if listARec.Code != http.StatusOK {
		t.Fatalf("User A list = %d", listARec.Code)
	}
	var listADTO handlers.AIModelConfigsListDTO
	if err := json.Unmarshal(listARec.Body.Bytes(), &listADTO); err != nil {
		t.Fatalf("unmarshal listADTO: %v", err)
	}
	if len(listADTO.Items) != 1 || listADTO.Items[0].ID != qaACloudDTO.ID {
		t.Fatalf("User A list leaked or missed records: %+v", listADTO.Items)
	}
	listNoKeyRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/settings/ai-models", "", cookieNoKey, "")
	var listNoKeyDTO handlers.AIModelConfigsListDTO
	_ = json.Unmarshal(listNoKeyRec.Body.Bytes(), &listNoKeyDTO)
	if len(listNoKeyDTO.Items) != 0 {
		t.Fatalf("expected empty list for userNoKey, got %+v", listNoKeyDTO.Items)
	}

	// Scenario 5 & Scenario 10: QA Engineer accesses Owner config ID (including changing Owner default) -> 403.
	for _, targetID := range []string{ownerLocalDTO.ID, ownerCloudDTO.ID} {
		for _, op := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPatch, "/api/v1/settings/ai-models/" + targetID, `{"is_default":false}`},
			{http.MethodPost, "/api/v1/settings/ai-models/" + targetID + "/test", ""},
			{http.MethodDelete, "/api/v1/settings/ai-models/" + targetID, ""},
		} {
			rec := doAuthRequest(t, h, op.method, op.path, op.body, cookieA, origin)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("QA A -> Owner %s %s = %d, want 403", op.method, op.path, rec.Code)
			}
		}
	}

	// Scenario 6 & Scenario 10: User A accesses User B config ID (including changing User B default) -> 403.
	for _, op := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPatch, "/api/v1/settings/ai-models/" + qaBCloudDTO.ID, `{"is_default":false,"name":"Hacked"}`},
		{http.MethodPost, "/api/v1/settings/ai-models/" + qaBCloudDTO.ID + "/test", ""},
		{http.MethodDelete, "/api/v1/settings/ai-models/" + qaBCloudDTO.ID, ""},
	} {
		rec := doAuthRequest(t, h, op.method, op.path, op.body, cookieA, origin)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("User A -> User B %s %s = %d, want 403", op.method, op.path, rec.Code)
		}
	}

	// Empty API key on PATCH retains existing encrypted key; Test Connection still succeeds!
	var cipherBefore, nonceBefore []byte
	if err := h.db.QueryRowContext(ctx,
		`SELECT api_key_encrypted, api_key_nonce FROM ai_model_configs WHERE id = $1`, qaACloudDTO.ID,
	).Scan(&cipherBefore, &nonceBefore); err != nil {
		t.Fatalf("query cipherBefore: %v", err)
	}
	if bytes.Contains(cipherBefore, []byte(qaACloudKey)) {
		t.Fatal("plaintext API key found in PostgreSQL api_key_encrypted column")
	}

	patchKeepKeyRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/settings/ai-models/"+qaACloudDTO.ID, `{
		"name": "QA A OpenAI Primary",
		"api_key": ""
	}`, cookieA, origin)
	if patchKeepKeyRec.Code != http.StatusOK {
		t.Fatalf("PATCH retain key = %d, body=%s", patchKeepKeyRec.Code, patchKeepKeyRec.Body.String())
	}
	var cipherAfterKeep, nonceAfterKeep []byte
	if err := h.db.QueryRowContext(ctx,
		`SELECT api_key_encrypted, api_key_nonce FROM ai_model_configs WHERE id = $1`, qaACloudDTO.ID,
	).Scan(&cipherAfterKeep, &nonceAfterKeep); err != nil {
		t.Fatalf("query cipherAfterKeep: %v", err)
	}
	if !bytes.Equal(cipherBefore, cipherAfterKeep) || !bytes.Equal(nonceBefore, nonceAfterKeep) {
		t.Fatal("expected empty api_key on PATCH to retain existing encrypted key and nonce")
	}

	// Real connection test for QA A Cloud provider succeeds.
	testARec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models/"+qaACloudDTO.ID+"/test", "", cookieA, origin)
	if testARec.Code != http.StatusOK {
		t.Fatalf("POST /test QA A = %d, body=%s", testARec.Code, testARec.Body.String())
	}
	var testADTO handlers.TestAIModelResponseDTO
	if err := json.Unmarshal(testARec.Body.Bytes(), &testADTO); err != nil {
		t.Fatalf("unmarshal testADTO: %v", err)
	}
	if !testADTO.Reachable || testADTO.ConnectionStatus != "connected" || testADTO.Config.ConnectionStatus != "connected" {
		t.Fatalf("expected connected status, got %+v", testADTO)
	}

	// Explicit key replacement rotates ciphertext & nonce and resets connection_status to not_tested.
	patchRotateRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/settings/ai-models/"+qaACloudDTO.ID, fmt.Sprintf(`{
		"api_key": %q
	}`, qaARotatedKey), cookieA, origin)
	if patchRotateRec.Code != http.StatusOK {
		t.Fatalf("PATCH rotate key = %d", patchRotateRec.Code)
	}
	var rotatedDTO handlers.AIModelConfigDTO
	_ = json.Unmarshal(patchRotateRec.Body.Bytes(), &rotatedDTO)
	if rotatedDTO.ConnectionStatus != "not_tested" {
		t.Fatalf("expected connection_status reset to not_tested on key rotation, got %s", rotatedDTO.ConnectionStatus)
	}
	var cipherRotated, nonceRotated []byte
	_ = h.db.QueryRowContext(ctx, `SELECT api_key_encrypted, api_key_nonce FROM ai_model_configs WHERE id = $1`, qaACloudDTO.ID).Scan(&cipherRotated, &nonceRotated)
	if bytes.Equal(cipherBefore, cipherRotated) || bytes.Equal(nonceBefore, nonceRotated) {
		t.Fatal("expected new random nonce and ciphertext after key rotation")
	}

	// Scenario 7: User with no configured API key -> Explicit configuration-required error (ErrNoProvider), NO fallback to Owner!
	_, _, err := h.aiModelSvc.Complete(ctx, aimodel.Principal{
		UserID:  userNoKey.ID,
		IsOwner: false,
	}, router.Selection{}, orch.ChatRequest{
		Messages: []orch.ChatMessage{{Role: "user", Content: "Hello"}},
	})
	if !errors.Is(err, router.ErrNoProvider) {
		t.Fatalf("expected router.ErrNoProvider for user without configured key, got %v", err)
	}

	// Scenario 5 (Router level): Invited QA Engineer passing Owner's config ID explicitly -> ErrConfigNotFound (no cross-user access).
	_, _, err = h.aiModelSvc.Complete(ctx, aimodel.Principal{
		UserID:  userA.ID,
		IsOwner: false,
	}, router.Selection{ConfigID: ownerLocalDTO.ID}, orch.ChatRequest{
		Messages: []orch.ChatMessage{{Role: "user", Content: "Hello"}},
	})
	if !errors.Is(err, router.ErrConfigNotFound) {
		t.Fatalf("expected router.ErrConfigNotFound when User A requests Owner ConfigID, got %v", err)
	}

	// Scenario 8: Router cannot access User B's selected provider -> Explicit failure, zero fallback to Owner or User A!
	failUserB = true
	_, _, err = h.aiModelSvc.Complete(ctx, aimodel.Principal{
		UserID:  userB.ID,
		IsOwner: false,
	}, router.Selection{}, orch.ChatRequest{
		Messages: []orch.ChatMessage{{Role: "user", Content: "Hello"}},
	})
	if !errors.Is(err, router.ErrDegradedUnavailab) {
		t.Fatalf("expected explicit ErrDegradedUnavailab when User B provider fails, got %v", err)
	}

	// User A completion uses ONLY User A's rotated key and succeeds.
	respA, usageA, err := h.aiModelSvc.Complete(ctx, aimodel.Principal{
		UserID:  userA.ID,
		IsOwner: false,
	}, router.Selection{}, orch.ChatRequest{
		Messages: []orch.ChatMessage{{Role: "user", Content: "Ping"}},
	})
	if err != nil || respA.Content != "OK-QAA-ROTATED" || usageA.ConfigID != qaACloudDTO.ID {
		t.Fatalf("expected User A completion with rotated key, got resp=%+v usage=%+v err=%v", respA, usageA, err)
	}

	// Verify Owner's default was NOT modified when User A and User B set their own defaults!
	ownerListRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/settings/ai-models", "", ownerCookie, "")
	var ownerListDTO handlers.AIModelConfigsListDTO
	_ = json.Unmarshal(ownerListRec.Body.Bytes(), &ownerListDTO)
	foundOwnerDefault := false
	for _, item := range ownerListDTO.Items {
		if item.ID == ownerLocalDTO.ID && item.IsDefault {
			foundOwnerDefault = true
		}
	}
	if !foundOwnerDefault {
		t.Fatalf("Owner default config was unexpectedly unset by other users: %+v", ownerListDTO.Items)
	}

	// Delete QA B config succeeds (204) and disappears from QA B list.
	delBRec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/settings/ai-models/"+qaBCloudDTO.ID, "", cookieB, origin)
	if delBRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE QA B config = %d, want 204", delBRec.Code)
	}

	// Scenario 9: Verify zero plaintext API key exposure in any HTTP response, application log buffer, or audit_logs table!
	allSecrets := []string{ownerCloudKey, qaACloudKey, qaARotatedKey, qaBCloudKey}
	combinedResponses := ownerCloudRec.Body.String() + qaACloudRec.Body.String() + listARec.Body.String() +
		patchKeepKeyRec.Body.String() + testARec.Body.String() + patchRotateRec.Body.String() + ownerListRec.Body.String()
	logsText := h.logBuf.String()

	auditPage, err := h.auditSvc.List(ctx, auditlog.Filter{Limit: 100})
	if err != nil {
		t.Fatalf("auditSvc.List: %v", err)
	}
	auditBytes, _ := json.Marshal(auditPage)
	auditText := string(auditBytes)

	for _, sec := range allSecrets {
		if strings.Contains(combinedResponses, sec) {
			t.Fatal("SECURITY VIOLATION: plaintext API key appeared in HTTP API response")
		}
		if strings.Contains(logsText, sec) {
			t.Fatal("SECURITY VIOLATION: plaintext API key appeared in application logs")
		}
		if strings.Contains(auditText, sec) {
			t.Fatal("SECURITY VIOLATION: plaintext API key appeared in audit_logs metadata")
		}
	}
}

func TestBYOAILiveOllamaConnectionAndRouterExecution(t *testing.T) {
	// Probe whether local Ollama is reachable on 127.0.0.1:11434 before executing live check.
	probeClient := &http.Client{Timeout: 2 * time.Second}
	probeResp, err := probeClient.Get("http://127.0.0.1:11434/api/tags")
	if err != nil {
		t.Skipf("local Ollama runtime not reachable on 127.0.0.1:11434: %v", err)
	}
	_ = probeResp.Body.Close()

	h := setupAuthHarness(t, false)
	h.cfg.RequestTimeout = 60 * time.Second
	h.withAIModelOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	origin := "http://127.0.0.1:5173"

	owner, ownerCookie := seedAndLoginQAUser(t, h, "live-ollama-owner@sentriq.local", "Live Ollama Owner", true, "")

	createRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", `{
		"name": "Local Ollama Qwen2.5 Coder",
		"provider_type": "local",
		"adapter_kind": "ollama",
		"base_url": "http://127.0.0.1:11434",
		"model_id": "qwen2.5-coder:3b",
		"max_context_tokens": 16384,
		"temperature": 0.1,
		"is_default": true
	}`, ownerCookie, origin)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create live Ollama config = %d, body=%s", createRec.Code, createRec.Body.String())
	}
	var created handlers.AIModelConfigDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created Ollama DTO: %v", err)
	}

	// Execute real HTTP connection check against live Ollama (GET /api/tags + POST /api/chat completion).
	testRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models/"+created.ID+"/test", "", ownerCookie, origin)
	if testRec.Code != http.StatusOK {
		t.Fatalf("live Ollama test endpoint = %d, body=%s", testRec.Code, testRec.Body.String())
	}
	var testDTO handlers.TestAIModelResponseDTO
	if err := json.Unmarshal(testRec.Body.Bytes(), &testDTO); err != nil {
		t.Fatalf("unmarshal live Ollama testDTO: %v", err)
	}
	if !testDTO.Reachable || testDTO.ConnectionStatus != "connected" {
		t.Fatalf("expected live Ollama connected, got status=%s detail=%q", testDTO.ConnectionStatus, testDTO.Detail)
	}
	t.Logf("LIVE OLLAMA CONNECTION VERIFIED: provider=%s model=%s status=%s latency_ms=%d models=%v",
		testDTO.AdapterKind, testDTO.ModelID, testDTO.ConnectionStatus, testDTO.LatencyMs, testDTO.AvailableModels)

	// Execute real completion through the per-user AI Model Router!
	chatResp, usage, err := h.aiModelSvc.Complete(ctx, aimodel.Principal{
		UserID:  owner.ID,
		IsOwner: owner.IsOwner,
	}, router.Selection{}, orch.ChatRequest{
		Messages:  []orch.ChatMessage{{Role: "user", Content: "Reply with the exact word SENTRIQ_OK"}},
		MaxTokens: 16,
	})
	if err != nil {
		t.Fatalf("live Ollama Model Router completion failed: %v", err)
	}
	if strings.TrimSpace(chatResp.Content) == "" {
		t.Fatal("expected non-empty completion content from live Ollama")
	}
	t.Logf("LIVE OLLAMA ROUTER COMPLETION VERIFIED: config=%s model=%s tokens_in=%d tokens_out=%d reply=%q",
		usage.ConfigID, usage.ModelID, usage.TokensIn, usage.TokensOut, strings.TrimSpace(chatResp.Content))
}

func TestBYOAITestConnectionTimeoutReturnsTimeoutStatusInsteadOf500(t *testing.T) {
	h := setupAuthHarness(t, false)
	origin := "http://127.0.0.1:5173"
	_, ownerCookie := seedAndLoginQAUser(t, h, "byoai-timeout-owner@sentriq.local", "Timeout Owner", true, "")

	hangingDoer := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})

	// Subcase A: probe times out before HTTP RequestTimeout -> persists status="timeout" and returns 200 TestAIModelResponse.
	h.cfg.RequestTimeout = 300 * time.Millisecond
	h.withAIModelOptions(t,
		aimodel.WithCloudDoerForTest(hangingDoer),
		aimodel.WithCheckTimeoutForTest(60*time.Millisecond),
	)

	createBody := `{
		"name":"NVIDIA Timeout Profile",
		"provider_type":"cloud",
		"adapter_kind":"nvidia_build",
		"base_url":"https://integrate.api.nvidia.com/v1",
		"model_id":"z-ai/glm-5.3-flash",
		"api_key":"nvapi-timeout-test-fixture-0001"
	}`
	createRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models", createBody, ownerCookie, origin)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /settings/ai-models = %d, body=%s", createRec.Code, createRec.Body.String())
	}
	var created handlers.AIModelConfigDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created config: %v", err)
	}

	testRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models/"+created.ID+"/test", "", ownerCookie, origin)
	if testRec.Code != http.StatusOK {
		t.Fatalf("expected 200 TestAIModelResponse on probe timeout, got %d body=%s", testRec.Code, testRec.Body.String())
	}
	var testDTO handlers.TestAIModelResponseDTO
	if err := json.Unmarshal(testRec.Body.Bytes(), &testDTO); err != nil {
		t.Fatalf("unmarshal testDTO: %v", err)
	}
	if testDTO.Reachable || testDTO.ConnectionStatus != string(orch.StatusTimeout) {
		t.Fatalf("expected connection_status=timeout reachable=false, got reachable=%v status=%s detail=%q",
			testDTO.Reachable, testDTO.ConnectionStatus, testDTO.Detail)
	}
	if testDTO.Config.ConnectionStatus != string(orch.StatusTimeout) {
		t.Fatalf("expected persisted config.connection_status=timeout, got %s", testDTO.Config.ConnectionStatus)
	}

	// Subcase B: parent HTTP RequestTimeout expires before probe check timeout -> returns 504 REQUEST_TIMEOUT (never 500).
	h.cfg.RequestTimeout = 50 * time.Millisecond
	h.withAIModelOptions(t,
		aimodel.WithCloudDoerForTest(hangingDoer),
		aimodel.WithCheckTimeoutForTest(200*time.Millisecond),
	)
	timeoutRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/settings/ai-models/"+created.ID+"/test", "", ownerCookie, origin)
	if timeoutRec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 REQUEST_TIMEOUT when parent context expires, got %d body=%s", timeoutRec.Code, timeoutRec.Body.String())
	}
	if !strings.Contains(timeoutRec.Body.String(), "REQUEST_TIMEOUT") {
		t.Fatalf("expected REQUEST_TIMEOUT error code, got body=%s", timeoutRec.Body.String())
	}
}
