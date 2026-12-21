package middleware

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
)

func TestRequireWorkerAuthIsolationAndExecutionBinding(t *testing.T) {
	issuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateWorkerSigningKeyPair: %v", err)
	}
	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	execA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	execB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	minted, err := issuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      execA,
		WorkerID:         "pw-worker-01",
		AttemptNumber:    1,
		VerifiedPlanHash: strings.Repeat("b", 64),
		TTL:              10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	r := chi.NewRouter()
	r.Use(RequireWorkerAuth(issuer.Verifier(), func() time.Time { return now }))
	r.With(RequireWorkerExecutionMatch).Post("/api/v1/internal/executions/{executionId}/result", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := AuthenticatedWorkerFromContext(r.Context())
		if !ok {
			t.Fatal("missing worker claims in context")
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"worker_id": claims.WorkerID})
	})

	// 1. Authorized worker matching executionId passes.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/internal/executions/"+execA+"/result", nil)
	reqOK.Header.Set("Authorization", "Bearer "+minted.Token)
	recOK := httptest.NewRecorder()
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("authorized worker status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
	}

	// 2. Worker token bound to execA targeting execB MUST be rejected with 403.
	reqWrongExec := httptest.NewRequest(http.MethodPost, "/api/v1/internal/executions/"+execB+"/result", nil)
	reqWrongExec.Header.Set("Authorization", "Bearer "+minted.Token)
	recWrongExec := httptest.NewRecorder()
	r.ServeHTTP(recWrongExec, reqWrongExec)
	if recWrongExec.Code != http.StatusForbidden {
		t.Fatalf("wrong executionId status = %d, want 403; body=%s", recWrongExec.Code, recWrongExec.Body.String())
	}

	// 3. Session cookie alone (no Bearer) MUST be rejected with 401.
	reqCookie := httptest.NewRequest(http.MethodPost, "/api/v1/internal/executions/"+execA+"/result", nil)
	reqCookie.AddCookie(&http.Cookie{
		Name:     httpx.AccessTokenCookieName,
		Value:    minted.Token,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	recCookie := httptest.NewRecorder()
	r.ServeHTTP(recCookie, reqCookie)
	if recCookie.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only auth status = %d, want 401", recCookie.Code)
	}

	// 4. QA user HS256 Bearer token MUST be rejected with 401.
	userSecret := make([]byte, 32)
	_, _ = rand.Read(userSecret)
	userTokMgr, _ := auth.NewTokenManager(userSecret)
	userJWT, _ := userTokMgr.MintAccessToken("11111111-1111-4111-8111-111111111111", "qa_engineer", 1, now)
	reqUser := httptest.NewRequest(http.MethodPost, "/api/v1/internal/executions/"+execA+"/result", nil)
	reqUser.Header.Set("Authorization", "Bearer "+userJWT)
	recUser := httptest.NewRecorder()
	r.ServeHTTP(recUser, reqUser)
	if recUser.Code != http.StatusUnauthorized {
		t.Fatalf("user JWT on worker route status = %d, want 401", recUser.Code)
	}
}
