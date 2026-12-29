package githubconn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
)

func generateTestRSAKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
}

func newTestClient(t *testing.T, baseURL string, opts ...func(*ClientConfig)) *Client {
	t.Helper()
	cfg := ClientConfig{
		APIBaseURL:      baseURL,
		AllowHTTPForLab: true,
		AllowPrivateLab: true,
		Timeout:         2 * time.Second,
		MaxRetries:      2,
		RetryBaseDelay:  5 * time.Millisecond,
		HTTPClient:      &http.Client{Timeout: 2 * time.Second},
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	return c
}

func TestClient_VerifyPAT_ListRepos_Metadata_Tree_ContentRedaction(t *testing.T) {
	const testToken = "github_pat_SUPERSECRETTOKENVALUE1234567890" // #nosec G101 -- synthetic mock token for unit test
	const leakedInFile = "ghp_ABCDEFGH1234567890secretvalue"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected read-only GET, got %s %s", r.Method, r.URL.Path)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-RateLimit-Limit", "5000")
		w.Header().Set("X-RateLimit-Remaining", "4997")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", time.Now().Add(time.Hour).Unix()))

		switch r.URL.Path {
		case "/user":
			w.Header().Set("X-OAuth-Scopes", "read:org, repo")
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "qa-alice", "id": 42, "type": "User"})
		case "/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id": 101, "name": "public-app", "full_name": "qa-alice/public-app",
					"private": false, "default_branch": "main", "description": "demo",
					"language": "Go", "size": 120, "html_url": "https://github.com/qa-alice/public-app",
					"owner": map[string]any{"login": "qa-alice"}, "permissions": map[string]any{"pull": true},
				},
				{
					"id": 102, "name": "private-api", "full_name": "qa-alice/private-api",
					"private": true, "default_branch": "develop", "description": "internal",
					"language": "TypeScript", "size": 540, "html_url": "https://github.com/qa-alice/private-api",
					"owner": map[string]any{"login": "qa-alice"}, "permissions": map[string]any{"pull": true, "push": false},
				},
			})
		case "/repos/qa-alice/private-api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 102, "name": "private-api", "full_name": "qa-alice/private-api",
				"private": true, "default_branch": "develop", "size": 540,
				"html_url": "https://github.com/qa-alice/private-api",
				"owner":    map[string]any{"login": "qa-alice"}, "permissions": map[string]any{"pull": true},
			})
		case "/repos/qa-alice/private-api/git/trees/develop":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"truncated": false,
				"tree": []map[string]any{
					{"path": "README.md", "mode": "100644", "type": "blob", "sha": "aaa", "size": 20},
					{"path": "config.env.example", "mode": "100644", "type": "blob", "sha": "bbb", "size": 80},
				},
			})
		case "/repos/qa-alice/private-api/contents/config.env.example":
			raw := "GITHUB_TOKEN=" + leakedInFile + "\nAPP_NAME=sentriq\n"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "file", "path": "config.env.example", "sha": "bbb",
				"size": len(raw), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(raw)),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	cred := ConnectionCredential{AuthType: AuthTypeFineGrainedPAT, Token: testToken}

	// Verify String/GoString never leak token.
	if strings.Contains(cred.String(), testToken) || strings.Contains(cred.GoString(), testToken) {
		t.Fatalf("ConnectionCredential leaked secret in String/GoString")
	}

	id, err := client.VerifyCredential(context.Background(), cred)
	if err != nil {
		t.Fatalf("VerifyCredential failed: %v", err)
	}
	if id.Login != "qa-alice" || id.RateLimit.Remaining == nil || *id.RateLimit.Remaining != 4997 {
		t.Fatalf("unexpected identity: %+v", id)
	}

	// List all + filter private + search.
	repos, err := client.ListRepositories(context.Background(), cred, 1, 30, "private", "api")
	if err != nil {
		t.Fatalf("ListRepositories failed: %v", err)
	}
	if len(repos.Items) != 1 || repos.Items[0].FullName != "qa-alice/private-api" || !repos.Items[0].Private {
		t.Fatalf("unexpected filtered repos: %+v", repos.Items)
	}

	meta, _, err := client.GetRepository(context.Background(), cred, "qa-alice", "private-api")
	if err != nil || meta.DefaultBranch != "develop" {
		t.Fatalf("GetRepository failed: meta=%+v err=%v", meta, err)
	}

	tree, err := client.GetRepositoryTree(context.Background(), cred, "qa-alice", "private-api", "develop", true, 50)
	if err != nil || len(tree.Entries) != 2 {
		t.Fatalf("GetRepositoryTree failed: tree=%+v err=%v", tree, err)
	}

	content, err := client.GetFileContent(context.Background(), cred, "qa-alice", "private-api", "config.env.example", "develop")
	if err != nil {
		t.Fatalf("GetFileContent failed: %v", err)
	}
	if strings.Contains(content.Content, leakedInFile) || !content.Redacted {
		t.Fatalf("expected secret in file preview to be redacted, got: %+v", content)
	}
	if !strings.Contains(content.Content, "APP_NAME=sentriq") {
		t.Fatalf("expected non-secret line preserved, got: %q", content.Content)
	}
}

func TestClient_GitHubAppInstallation_ReadOnlyEnforcement(t *testing.T) {
	pemKey := generateTestRSAKeyPEM(t)
	var exchangedBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/installations/777/access_tokens":
			if r.Method != http.MethodPost {
				t.Errorf("expected POST for token exchange, got %s", r.Method)
			}
			b, _ := io.ReadAll(r.Body)
			exchangedBody = string(b)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":       "ghs_ephemeral_read_only_token_123456", // #nosec G101 -- synthetic mock token
				"permissions": map[string]string{"contents": "read", "metadata": "read"},
			})
		case "/installation/repositories":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"repositories": []map[string]any{
					{
						"id": 999, "name": "org-repo", "full_name": "acme/org-repo",
						"private": true, "default_branch": "main",
						"owner": map[string]any{"login": "acme", "id": 500, "type": "Organization"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	cred := ConnectionCredential{
		AuthType:       AuthTypeGitHubAppInstallation,
		AppID:          12345,
		InstallationID: 777,
		PrivateKeyPEM:  pemKey,
	}
	id, err := client.VerifyCredential(context.Background(), cred)
	if err != nil {
		t.Fatalf("App VerifyCredential failed: %v", err)
	}
	if !strings.Contains(exchangedBody, `"contents":"read"`) || !strings.Contains(exchangedBody, `"metadata":"read"`) {
		t.Fatalf("token exchange must request strictly read-only permissions, got: %s", exchangedBody)
	}
	if id.Login != "acme" || id.AccountType != "Organization" {
		t.Fatalf("unexpected app identity: %+v", id)
	}

	// Verify fail-closed rejection if GitHub unexpectedly grants contents:write.
	writeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":       "ghs_should_be_rejected_123456", // #nosec G101 -- synthetic mock token
			"permissions": map[string]string{"contents": "write", "metadata": "read"},
		})
	}))
	defer writeSrv.Close()
	wc := newTestClient(t, writeSrv.URL)
	_, _, err = wc.ResolveReadOnlyAccessToken(context.Background(), cred)
	if !errors.Is(err, ErrReadOnlyViolation) {
		t.Fatalf("expected ErrReadOnlyViolation when contents:write returned, got %v", err)
	}
}

func TestClient_ReadOnlyMethodsBlocked(t *testing.T) {
	client := newTestClient(t, "http://127.0.0.1:1")
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		err := client.ExecuteRawMethodForTest(context.Background(), m, "/repos/org/repo/git/refs", "tok")
		if !errors.Is(err, ErrReadOnlyViolation) {
			t.Fatalf("expected ErrReadOnlyViolation for method %s, got %v", m, err)
		}
	}
}

func TestClient_InvalidCred_RateLimit_Timeout_Retry_ScopeWarning(t *testing.T) {
	t.Run("401 invalid credential", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		c := newTestClient(t, srv.URL)
		_, err := c.VerifyCredential(context.Background(), ConnectionCredential{AuthType: AuthTypeFineGrainedPAT, Token: "ghp_bad1234567890"})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Code != ErrCodeInvalidCredential {
			t.Fatalf("expected GITHUB_INVALID_CREDENTIAL, got %v", err)
		}
		if strings.Contains(err.Error(), "ghp_bad1234567890") {
			t.Fatalf("token leaked in error: %s", err.Error())
		}
	})

	t.Run("429 rate limit no blind retry", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()
		c := newTestClient(t, srv.URL)
		_, err := c.ListRepositories(context.Background(), ConnectionCredential{AuthType: AuthTypeFineGrainedPAT, Token: "tok"}, 1, 10, "all", "")
		var ae *APIError
		if !errors.As(err, &ae) || ae.Code != ErrCodeRateLimited {
			t.Fatalf("expected GITHUB_RATE_LIMITED, got %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 call without retrying 429, got %d", calls.Load())
		}
	})

	t.Run("503 transient retry succeeds", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "recovered", "id": 1, "type": "User"})
		}))
		defer srv.Close()
		c := newTestClient(t, srv.URL)
		id, err := c.VerifyCredential(context.Background(), ConnectionCredential{AuthType: AuthTypeFineGrainedPAT, Token: "tok"})
		if err != nil || id.Login != "recovered" || calls.Load() != 2 {
			t.Fatalf("expected retry recovery on 503, calls=%d id=%+v err=%v", calls.Load(), id, err)
		}
	})

	t.Run("timeout classified cleanly", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		c := newTestClient(t, srv.URL, func(cfg *ClientConfig) {
			cfg.Timeout = 50 * time.Millisecond
			cfg.MaxRetries = 0
		})
		_, err := c.VerifyCredential(context.Background(), ConnectionCredential{AuthType: AuthTypeFineGrainedPAT, Token: "tok"})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Code != ErrCodeTimeout {
			t.Fatalf("expected GITHUB_TIMEOUT, got %v", err)
		}
	})

	t.Run("broad oauth scopes warning", func(t *testing.T) {
		scopes, warn := inspectOAuthScopes("repo, delete_repo, admin:org, workflow")
		if len(scopes) != 4 || !strings.Contains(warn, "delete_repo") || !strings.Contains(warn, "admin:org") {
			t.Fatalf("expected warning for broad scopes, got scopes=%v warn=%q", scopes, warn)
		}
	})

	t.Run("path traversal and SSRF blocked", func(t *testing.T) {
		if _, err := ValidateRepoRelativePath("../etc/passwd"); err == nil {
			t.Fatalf("expected traversal path rejected")
		}
		if _, err := NewClient(ClientConfig{APIBaseURL: "http://api.github.com"}); err == nil {
			t.Fatalf("expected non-HTTPS blocked in production mode")
		}
		if _, err := NewClient(ClientConfig{APIBaseURL: "https://evil.example.com"}); err == nil {
			t.Fatalf("expected non-allowlisted host blocked")
		}
	})
}

func TestVault_TableGitHubConnectionsAAD(t *testing.T) {
	key := make([]byte, crypto.MasterKeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	v, err := crypto.NewVault(key)
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	aad := crypto.AADContext{
		Table:     crypto.TableGitHubConnections,
		RecordID:  "11111111-1111-4111-8111-111111111111",
		ProjectID: crypto.GlobalProjectScopeID,
	}
	ct, nonce, err := v.Encrypt([]byte(`{"auth_type":"fine_grained_pat","token":"secret"}`), aad)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	pt, err := v.Decrypt(ct, nonce, aad)
	if err != nil || !strings.Contains(string(pt), "secret") {
		t.Fatalf("Decrypt failed: %v", err)
	}
	wrongAAD := aad
	wrongAAD.RecordID = "22222222-2222-4222-8222-222222222222"
	if _, err := v.Decrypt(ct, nonce, wrongAAD); err == nil {
		t.Fatalf("expected AAD mismatch decrypt failure")
	}
}
