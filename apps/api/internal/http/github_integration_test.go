package httpapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/githubconn"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func TestGitHubIntegration_EndToEnd_Isolation_Security_Audit(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SENTRIQ_DB_DSN"))
	if dsn == "" {
		t.Skip("SENTRIQ_DB_DSN not set; skipping PostgreSQL GitHub integration test")
	}

	ctx := context.Background()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping db: %v", err)
	}

	// Ensure migration 00018 schema exists.
	var hasTable bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.github_connections') IS NOT NULL`).Scan(&hasTable); err != nil || !hasTable {
		t.Skip("github_connections migration (00018) not applied on SENTRIQ_DB_DSN")
	}

	const validToken = "github_pat_ALICE_READ_ONLY_SECRET_9876543210" // #nosec G101 -- synthetic mock token for integration test
	const fileSecret = "ghp_FILE_SECRET_MUST_BE_REDACTED_123456"      // #nosec G101 -- synthetic mock secret for redaction test

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && (r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/access_tokens")) {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			_ = json.NewEncoder(w).Encode(map[string]any{ // #nosec G101 -- synthetic mock installation token for integration test
				"token":       "ghs_app_ro_ephemeral_token_001",
				"permissions": map[string]string{"contents": "read", "metadata": "read"},
			})
			return
		}
		authz := r.Header.Get("Authorization")
		if authz != "Bearer "+validToken && authz != "Bearer ghs_app_ro_ephemeral_token_001" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-RateLimit-Remaining", "4990")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", time.Now().Add(time.Hour).Unix()))

		switch r.URL.Path {
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "alice-sec", "id": 1001, "type": "User"})
		case "/installation/repositories":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"repositories": []map[string]any{
					{
						"id": 2001, "name": "app-priv", "full_name": "acme/app-priv",
						"private": true, "default_branch": "main", "html_url": "https://github.com/acme/app-priv",
						"owner": map[string]any{"login": "acme", "id": 500, "type": "Organization"},
					},
				},
			})
		case "/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id": 3001, "name": "public-demo", "full_name": "alice-sec/public-demo",
					"private": false, "default_branch": "main", "description": "public",
					"language": "Go", "size": 50, "html_url": "https://github.com/alice-sec/public-demo",
					"owner": map[string]any{"login": "alice-sec"}, "permissions": map[string]any{"pull": true},
				},
				{
					"id": 3002, "name": "private-vault", "full_name": "alice-sec/private-vault",
					"private": true, "default_branch": "main", "description": "private",
					"language": "TypeScript", "size": 240, "html_url": "https://github.com/alice-sec/private-vault",
					"owner": map[string]any{"login": "alice-sec"}, "permissions": map[string]any{"pull": true},
				},
			})
		case "/repos/alice-sec/private-vault":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 3002, "name": "private-vault", "full_name": "alice-sec/private-vault",
				"private": true, "default_branch": "main", "size": 240,
				"html_url": "https://github.com/alice-sec/private-vault",
				"owner":    map[string]any{"login": "alice-sec"}, "permissions": map[string]any{"pull": true},
			})
		case "/repos/alice-sec/public-demo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 3001, "name": "public-demo", "full_name": "alice-sec/public-demo",
				"private": false, "default_branch": "main", "size": 50,
				"html_url": "https://github.com/alice-sec/public-demo",
				"owner":    map[string]any{"login": "alice-sec"}, "permissions": map[string]any{"pull": true},
			})
		case "/repos/alice-sec/private-vault/git/trees/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"truncated": false,
				"tree": []map[string]any{
					{"path": "src/app.ts", "mode": "100644", "type": "blob", "sha": "abc", "size": 64},
				},
			})
		case "/repos/alice-sec/private-vault/contents/src/app.ts":
			raw := "export const TOKEN = '" + fileSecret + "';\nexport const OK = true;\n"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "file", "path": "src/app.ts", "sha": "abc",
				"size": len(raw), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(raw)),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghMock.Close()

	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	var aliceID, bobID, aliceProjID, bobProjID string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (email, full_name, password_hash, role, account_status, is_owner)
		VALUES ($1, 'Alice E10', 'hash', 'qa_engineer', 'active', true) RETURNING id::text`,
		"alice-e10-"+stamp+"@sentriq.local").Scan(&aliceID); err != nil {
		t.Fatalf("insert alice: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (email, full_name, password_hash, role, account_status, is_owner)
		VALUES ($1, 'Bob E10', 'hash', 'qa_engineer', 'active', false) RETURNING id::text`,
		"bob-e10-"+stamp+"@sentriq.local").Scan(&bobID); err != nil {
		t.Fatalf("insert bob: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (name, description, status, created_by)
		VALUES ($1, 'Alice Proj', 'active', $2::uuid) RETURNING id::text`,
		"Alice E10 "+stamp, aliceID).Scan(&aliceProjID); err != nil {
		t.Fatalf("insert alice project: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (name, description, status, created_by)
		VALUES ($1, 'Bob Proj', 'active', $2::uuid) RETURNING id::text`,
		"Bob E10 "+stamp, bobID).Scan(&bobProjID); err != nil {
		t.Fatalf("insert bob project: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM projects WHERE id IN ($1::uuid, $2::uuid)`, aliceProjID, bobProjID)
		_, _ = db.ExecContext(ctx, `DELETE FROM github_connections WHERE user_id IN ($1::uuid, $2::uuid)`, aliceID, bobID)
		_, _ = db.ExecContext(ctx, `DELETE FROM audit_logs WHERE actor_id IN ($1::uuid, $2::uuid)`, aliceID, bobID)
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id IN ($1::uuid, $2::uuid)`, aliceID, bobID)
	}()

	key := make([]byte, crypto.MasterKeySize)
	for i := range key {
		key[i] = byte(i + 7)
	}
	vault, err := crypto.NewVault(key)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	auditSvc, err := auditlog.New(db)
	if err != nil {
		t.Fatalf("audit init: %v", err)
	}
	userRepo, err := user.NewRepository(db)
	if err != nil {
		t.Fatalf("user repo: %v", err)
	}
	tokenMgr, err := auth.NewTokenManager([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("token mgr: %v", err)
	}
	authSvc, err := auth.NewService(db, userRepo, auditSvc, tokenMgr)
	if err != nil {
		t.Fatalf("auth svc: %v", err)
	}
	ghRepo, err := githubconn.NewRepository(db)
	if err != nil {
		t.Fatalf("gh repo: %v", err)
	}
	ghSvc, err := githubconn.NewService(db, ghRepo, vault, auditSvc, githubconn.WithClientConfig(githubconn.ClientConfig{
		APIBaseURL:      ghMock.URL,
		AllowHTTPForLab: true,
		AllowPrivateLab: true,
		Timeout:         2 * time.Second,
		MaxRetries:      1,
		RetryBaseDelay:  5 * time.Millisecond,
		HTTPClient:      &http.Client{Timeout: 2 * time.Second},
	}))
	if err != nil {
		t.Fatalf("gh svc: %v", err)
	}
	ghHandler := handlers.NewGitHubHandler(ghSvc, slog.Default())
	projRepo, err := project.NewRepository(db)
	if err != nil {
		t.Fatalf("proj repo: %v", err)
	}
	projSvc, err := project.NewService(db, projRepo, auditSvc)
	if err != nil {
		t.Fatalf("proj svc: %v", err)
	}
	projHandler := handlers.NewProjectHandler(projSvc, slog.Default())

	// Full router mounting GitHubHandler + ProjectHandler with real RequireAuth + RequireResourceOwner.
	cfg := config.Config{
		RequestTimeout: 10 * time.Second,
		AllowedOrigins: []string{"http://localhost:5173"},
	}
	router := httpapi.NewRouterWithDeps(cfg, slog.Default(), httpapi.Dependencies{
		DB:             db,
		AuthSvc:        authSvc,
		ProjectHandler: projHandler,
		GitHubHandler:  ghHandler,
	})

	aliceTok, err := tokenMgr.MintAccessToken(aliceID, "qa_engineer", 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("issue alice token: %v", err)
	}
	bobTok, err := tokenMgr.MintAccessToken(bobID, "qa_engineer", 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("issue bob token: %v", err)
	}

	doReq := func(method, path, bearer string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated caller must get 401.
	if rec := doReq(http.MethodGet, "/api/v1/integrations/github/connections", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Invalid credential rejected with 422 and token NOT leaked.
	badRec := doReq(http.MethodPost, "/api/v1/integrations/github/connections", aliceTok, map[string]any{ // #nosec G101 -- synthetic rejected mock token for integration test
		"label": "Bad Token", "auth_type": "fine_grained_pat", "token": "ghp_BADTOKEN999999999999",
	})
	if badRec.Code != http.StatusUnprocessableEntity || strings.Contains(badRec.Body.String(), "ghp_BADTOKEN999999999999") {
		t.Fatalf("expected 422 secret-free rejection, got %d body=%s", badRec.Code, badRec.Body.String())
	}

	// 3. Valid PAT connection created, secret NOT returned in API response.
	createRec := doReq(http.MethodPost, "/api/v1/integrations/github/connections", aliceTok, map[string]any{
		"label": "Alice GitHub", "auth_type": "fine_grained_pat", "token": validToken,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create connection, got %d body=%s", createRec.Code, createRec.Body.String())
	}
	if strings.Contains(createRec.Body.String(), validToken) {
		t.Fatalf("raw token leaked in create response!")
	}
	var connDTO struct {
		ID                 string `json:"id"`
		GitHubAccountLogin string `json:"github_account_login"`
		HasCredential      bool   `json:"has_credential"`
		Status             string `json:"status"`
		ReadOnlyEnforced   bool   `json:"read_only_enforced"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &connDTO); err != nil {
		t.Fatalf("decode conn: %v", err)
	}
	if connDTO.GitHubAccountLogin != "alice-sec" || !connDTO.HasCredential || connDTO.Status != "active" || !connDTO.ReadOnlyEnforced {
		t.Fatalf("unexpected conn dto: %+v", connDTO)
	}

	// 4. Cross-user isolation: Bob MUST get 403 accessing Alice's connection.
	if rec := doReq(http.MethodGet, "/api/v1/integrations/github/connections/"+connDTO.ID, bobTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user get, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/integrations/github/connections/"+connDTO.ID+"/repositories", bobTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user list repos, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. GitHub App installation connection works cleanly.
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	appRec := doReq(http.MethodPost, "/api/v1/integrations/github/connections", aliceTok, map[string]any{
		"label": "Acme App RO", "auth_type": "github_app_installation",
		"app_id": 123, "installation_id": 456, "private_key_pem": pemStr,
	})
	if appRec.Code != http.StatusCreated || strings.Contains(appRec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("expected 201 secret-free App connection, got %d body=%s", appRec.Code, appRec.Body.String())
	}

	// 6. Private repository association without confirm_private_access MUST fail via HTTP (422).
	noConfirmRec := doReq(http.MethodPost, "/api/v1/projects/"+aliceProjID+"/github/repositories/associate", aliceTok, map[string]any{
		"connection_id": connDTO.ID, "owner": "alice-sec", "repo": "private-vault", "confirm_private_access": false,
	})
	if noConfirmRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 without confirm_private_access, got %d body=%s", noConfirmRec.Code, noConfirmRec.Body.String())
	}

	// 7. Cross-project / cross-user association via HTTP MUST fail (403).
	crossProjRec := doReq(http.MethodPost, "/api/v1/projects/"+bobProjID+"/github/repositories/associate", bobTok, map[string]any{
		"connection_id": connDTO.ID, "owner": "alice-sec", "repo": "public-demo", "confirm_private_access": true,
	})
	if crossProjRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user connection association, got %d body=%s", crossProjRec.Code, crossProjRec.Body.String())
	}

	// 8. Valid private repo association with explicit confirmation succeeds via HTTP (201).
	assocRec := doReq(http.MethodPost, "/api/v1/projects/"+aliceProjID+"/github/repositories/associate", aliceTok, map[string]any{
		"connection_id": connDTO.ID, "owner": "alice-sec", "repo": "private-vault",
		"confirm_private_access": true, "authorization_note": "Owner authorized E10-T01",
	})
	if assocRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 private repo associated, got %d body=%s", assocRec.Code, assocRec.Body.String())
	}
	var assoc struct {
		TargetID         string `json:"target_id"`
		ReadOnlyEnforced bool   `json:"read_only_enforced"`
	}
	if err := json.Unmarshal(assocRec.Body.Bytes(), &assoc); err != nil || assoc.TargetID == "" || !assoc.ReadOnlyEnforced {
		t.Fatalf("unexpected assoc dto: %+v err=%v", assoc, err)
	}

	// 8b. Verify real host-side ResolveTokenForAcquisition against Vault + PostgreSQL:
	// active PAT works, active App exchanges read-only token, cross-user fails, invalid fails.
	resolvedPAT, err := ghSvc.ResolveTokenForAcquisition(ctx, aliceID, connDTO.ID)
	if err != nil || resolvedPAT != validToken {
		t.Fatalf("expected active PAT resolved from Vault, got match=%v err=%v", resolvedPAT == validToken, err)
	}
	var appDTO struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(appRec.Body.Bytes(), &appDTO); err != nil || appDTO.ID == "" {
		t.Fatalf("decode appDTO: %+v err=%v", appDTO, err)
	}
	resolvedAppTok, err := ghSvc.ResolveTokenForAcquisition(ctx, aliceID, appDTO.ID)
	if err != nil || resolvedAppTok != "ghs_app_ro_ephemeral_token_001" {
		t.Fatalf("expected GitHub App RO token resolved, got err=%v", err)
	}
	if _, err := ghSvc.ResolveTokenForAcquisition(ctx, bobID, connDTO.ID); err == nil {
		t.Fatalf("expected cross-user ResolveTokenForAcquisition denied")
	}
	// Mark App connection invalid and confirm ResolveTokenForAcquisition rejects it fail-closed.
	if _, err := db.ExecContext(ctx, `UPDATE github_connections SET status = 'invalid' WHERE id = $1::uuid`, appDTO.ID); err != nil {
		t.Fatalf("mark app connection invalid: %v", err)
	}
	if _, err := ghSvc.ResolveTokenForAcquisition(ctx, aliceID, appDTO.ID); err == nil {
		t.Fatalf("expected invalid connection rejected by ResolveTokenForAcquisition")
	}

	// 9. Read-only file preview via HTTP redacts embedded secret.
	contentRec := doReq(http.MethodGet, "/api/v1/projects/"+aliceProjID+"/targets/"+assoc.TargetID+"/github/contents?path=src/app.ts&ref=main", aliceTok, nil)
	if contentRec.Code != http.StatusOK || strings.Contains(contentRec.Body.String(), fileSecret) {
		t.Fatalf("expected 200 redacted target file content, got %d body=%s", contentRec.Code, contentRec.Body.String())
	}

	// 10. Cross-project target access denied via HTTP for Bob (403).
	if rec := doReq(http.MethodGet, "/api/v1/projects/"+aliceProjID+"/targets/"+assoc.TargetID+"/github/contents?path=src/app.ts&ref=main", bobTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-project HTTP file read, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 11. Disconnect wipes credential in DB and blocks subsequent reads.
	discRec := doReq(http.MethodPost, "/api/v1/integrations/github/connections/"+connDTO.ID+"/disconnect", aliceTok, map[string]any{"mode": "revoked"})
	if discRec.Code != http.StatusOK {
		t.Fatalf("expected 200 disconnect, got %d body=%s", discRec.Code, discRec.Body.String())
	}
	var encLen sql.NullInt64
	_ = db.QueryRowContext(ctx, `SELECT octet_length(credential_encrypted) FROM github_connections WHERE id = $1::uuid`, connDTO.ID).Scan(&encLen)
	if encLen.Valid && encLen.Int64 > 0 {
		t.Fatalf("expected encrypted credential wiped after disconnect/revoke, got len=%d", encLen.Int64)
	}
	if rec := doReq(http.MethodGet, "/api/v1/integrations/github/connections/"+connDTO.ID+"/repositories", aliceTok, nil); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 after revoke, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 12. Audit logs recorded cleanly without leaking tokens.
	var auditCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM audit_logs
		 WHERE actor_id = $1::uuid
		   AND event_type IN ('github_connection.created','github_connection.validation_failed','github_repository.associated','github_connection.revoked')`,
		aliceID).Scan(&auditCount); err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	if auditCount < 4 {
		t.Fatalf("expected at least 4 github audit events, got %d", auditCount)
	}
	var leakedCount int
	_ = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM audit_logs
		 WHERE actor_id = $1::uuid
		   AND (metadata::text LIKE '%ALICE_READ_ONLY_SECRET%' OR metadata::text LIKE '%BADTOKEN999999999999%')`,
		aliceID).Scan(&leakedCount)
	if leakedCount != 0 {
		t.Fatalf("secret leaked in audit_logs metadata!")
	}
}
