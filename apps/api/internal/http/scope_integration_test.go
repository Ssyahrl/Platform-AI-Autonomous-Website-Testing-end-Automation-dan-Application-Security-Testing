package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
)

func TestScopeDefaultCRUDAndPersistence(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	_, cookie := seedAndLoginQAUser(t, h, "scope-owner@sentriq.local", "Scope QA", true, "")
	proj := createTestProject(t, h, cookie, "Scope Lifecycle Project")

	bearerSecret := randomAuthCredential(t, "scope-bearer")
	webCreateRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", fmt.Sprintf(`{
		"target_type": "web_url",
		"name": "Web Target",
		"web_url": "https://staging.example.test:8443/app",
		"authorization_status": "declared_authorized",
		"auth_config": {"type": "bearer", "token": %q}
	}`, bearerSecret), cookie, origin)
	if webCreateRec.Code != http.StatusCreated {
		t.Fatalf("create web target status = %d; body=%s", webCreateRec.Code, webCreateRec.Body.String())
	}
	var webTgt handlers.ProjectTargetDTO
	if err := json.Unmarshal(webCreateRec.Body.Bytes(), &webTgt); err != nil {
		t.Fatalf("decode webTgt: %v", err)
	}

	var beforeWebURL string
	var beforeEnc, beforeNonce []byte
	if err := h.db.QueryRowContext(ctx,
		`SELECT web_url, auth_config_encrypted, auth_config_nonce FROM project_targets WHERE id = $1::uuid`, webTgt.ID).
		Scan(&beforeWebURL, &beforeEnc, &beforeNonce); err != nil {
		t.Fatalf("snapshot target credentials before scope update: %v", err)
	}

	repoCreateRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "github_repo",
		"name": "Repo Target",
		"repo_url": "https://github.com/sentriq/demo",
		"default_branch": "main",
		"authorization_status": "declared_authorized"
	}`, cookie, origin)
	if repoCreateRec.Code != http.StatusCreated {
		t.Fatalf("create github target status = %d; body=%s", repoCreateRec.Code, repoCreateRec.Body.String())
	}
	var repoTgt handlers.ProjectTargetDTO
	if err := json.Unmarshal(repoCreateRec.Body.Bytes(), &repoTgt); err != nil {
		t.Fatalf("decode repoTgt: %v", err)
	}

	// Count audit logs before GET /scope to guarantee GET does not write audit entries.
	projFilter := proj.ID
	beforeAudit, err := h.auditSvc.List(ctx, auditlog.Filter{ProjectID: &projFilter, Page: 1, Limit: 50})
	if err != nil {
		t.Fatalf("audit list before GET: %v", err)
	}

	// 1. GET default web scope.
	getWebRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/targets/"+webTgt.ID+"/scope", "", cookie, "")
	if getWebRec.Code != http.StatusOK {
		t.Fatalf("GET web scope status = %d, want 200; body=%s", getWebRec.Code, getWebRec.Body.String())
	}
	var webScope handlers.TargetScopeDTO
	if err := json.Unmarshal(getWebRec.Body.Bytes(), &webScope); err != nil {
		t.Fatalf("decode webScope: %v", err)
	}
	if webScope.AllowAutoRegister || webScope.ConsentPolicy != scope.ConsentRejectAll {
		t.Fatalf("expected default allow_auto_register=false and consent_policy=reject_all, got %+v", webScope)
	}
	if !slices.Equal(webScope.AllowedHosts, []string{"staging.example.test:8443"}) ||
		!slices.Equal(webScope.IncludePaths, []string{"/*"}) ||
		len(webScope.ExcludePaths) != 0 ||
		!slices.Equal(webScope.AllowedMethods, []string{"GET", "POST"}) ||
		webScope.AllowActiveScan ||
		webScope.MaxRequestsPerSec != 10 ||
		webScope.MaxCrawlDepth != 3 ||
		webScope.PrivacyLevel != scope.PrivacyStandard {
		t.Fatalf("unexpected default web scope: %+v", webScope)
	}

	// 2. GET default GitHub scope.
	getRepoRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/targets/"+repoTgt.ID+"/scope", "", cookie, "")
	if getRepoRec.Code != http.StatusOK {
		t.Fatalf("GET github scope status = %d, want 200; body=%s", getRepoRec.Code, getRepoRec.Body.String())
	}
	var repoScope handlers.TargetScopeDTO
	if err := json.Unmarshal(getRepoRec.Body.Bytes(), &repoScope); err != nil {
		t.Fatalf("decode repoScope: %v", err)
	}
	if !slices.Equal(repoScope.AllowedHosts, []string{"github.com", "api.github.com", "codeload.github.com"}) ||
		!slices.Equal(repoScope.AllowedMethods, []string{"GET"}) ||
		repoScope.AllowActiveScan ||
		repoScope.RepoMaxSizeMB != 100 ||
		repoScope.RepoMaxExtractedMB != 250 ||
		repoScope.RepoMaxFileCount != 15000 ||
		repoScope.RepoMaxSingleFileKB != 2048 ||
		len(repoScope.RepoExcludeGlobs) == 0 {
		t.Fatalf("unexpected default github scope: %+v", repoScope)
	}

	afterGetAudit, err := h.auditSvc.List(ctx, auditlog.Filter{ProjectID: &projFilter, Page: 1, Limit: 50})
	if err != nil {
		t.Fatalf("audit list after GET: %v", err)
	}
	if len(afterGetAudit.Items) != len(beforeAudit.Items) {
		t.Fatalf("GET /scope emitted %d unexpected audit entries", len(afterGetAudit.Items)-len(beforeAudit.Items))
	}

	// 3. PUT valid web scope + verify persistence and untouched target URL/credentials.
	putWebRec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", `{
		"allowed_hosts": ["staging.example.test:8443"],
		"include_paths": ["/api/*", "/checkout/*"],
		"exclude_paths": ["/logout", "/admin/reset"],
		"allowed_methods": ["GET", "POST", "PUT"],
		"allow_active_scan": true,
		"max_requests_per_sec": 25,
		"max_crawl_depth": 5,
		"privacy_level": "confidential"
	}`, cookie, origin)
	if putWebRec.Code != http.StatusOK {
		t.Fatalf("PUT web scope status = %d, want 200; body=%s", putWebRec.Code, putWebRec.Body.String())
	}
	var putWebRes handlers.UpdateScopeResponseDTO
	if err := json.Unmarshal(putWebRec.Body.Bytes(), &putWebRes); err != nil {
		t.Fatalf("decode putWebRes: %v", err)
	}
	if putWebRes.InvalidatedApprovalIDs == nil ||
		!putWebRes.Scope.AllowActiveScan ||
		putWebRes.Scope.MaxRequestsPerSec != 25 ||
		putWebRes.Scope.MaxCrawlDepth != 5 ||
		putWebRes.Scope.PrivacyLevel != scope.PrivacyConfidential {
		t.Fatalf("unexpected PUT web scope response: %+v", putWebRes)
	}

	var afterWebURL string
	var afterEnc, afterNonce []byte
	if err := h.db.QueryRowContext(ctx,
		`SELECT web_url, auth_config_encrypted, auth_config_nonce FROM project_targets WHERE id = $1::uuid`, webTgt.ID).
		Scan(&afterWebURL, &afterEnc, &afterNonce); err != nil {
		t.Fatalf("query target after scope update: %v", err)
	}
	if afterWebURL != beforeWebURL || !bytes.Equal(beforeEnc, afterEnc) || !bytes.Equal(beforeNonce, afterNonce) {
		t.Fatal("PUT /scope modified target URL or encrypted credentials")
	}

	// 4. PUT valid GitHub scope with repo limits + verify DB persistence.
	putRepoRec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+repoTgt.ID+"/scope", `{
		"allowed_hosts": ["github.com", "codeload.github.com"],
		"include_paths": ["/*"],
		"exclude_paths": [],
		"allowed_methods": ["GET", "HEAD"],
		"allow_active_scan": false,
		"max_requests_per_sec": 15,
		"max_crawl_depth": 2,
		"repo_max_size_mb": 50,
		"repo_max_extracted_mb": 120,
		"repo_max_file_count": 5000,
		"repo_max_single_file_kb": 1024,
		"repo_exclude_globs": ["node_modules/**", "dist/**", ".git/**"],
		"privacy_level": "confidential"
	}`, cookie, origin)
	if putRepoRec.Code != http.StatusOK {
		t.Fatalf("PUT github scope status = %d, want 200; body=%s", putRepoRec.Code, putRepoRec.Body.String())
	}
	var dbRepoSize, dbRepoFiles int
	var dbPrivacy string
	if err := h.db.QueryRowContext(ctx,
		`SELECT repo_max_size_mb, repo_max_file_count, privacy_level FROM target_scopes WHERE target_id = $1::uuid`, repoTgt.ID).
		Scan(&dbRepoSize, &dbRepoFiles, &dbPrivacy); err != nil {
		t.Fatalf("query updated github scope: %v", err)
	}
	if dbRepoSize != 50 || dbRepoFiles != 5000 || dbPrivacy != scope.PrivacyConfidential {
		t.Fatalf("unexpected DB github scope values: size=%d files=%d privacy=%q", dbRepoSize, dbRepoFiles, dbPrivacy)
	}

	// Audit log contains target_scope.updated without secrets and hash chain verifies.
	afterPutAudit, err := h.auditSvc.List(ctx, auditlog.Filter{ProjectID: &projFilter, Page: 1, Limit: 50})
	if err != nil {
		t.Fatalf("audit list after PUT: %v", err)
	}
	foundScopeEvent := false
	for _, e := range afterPutAudit.Items {
		if e.EventType == "target_scope.updated" {
			foundScopeEvent = true
		}
		metaBytes, _ := json.Marshal(e.Metadata)
		if strings.Contains(string(metaBytes), bearerSecret) {
			t.Fatal("target credential leaked into audit_logs metadata")
		}
	}
	if !foundScopeEvent {
		t.Fatal("expected target_scope.updated audit event")
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}

func TestScopeAuthorizationValidationAndNegativePolicy(t *testing.T) {
	h := setupAuthHarness(t, false)
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "scope-alice@sentriq.local", "Alice QA", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "scope-bob@sentriq.local", "Bob QA", false, userA.ID)

	projA := createTestProject(t, h, cookieA, "Alice Scope Project")

	webRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Alice Web",
		"web_url": "https://staging.example.test",
		"authorization_status": "declared_authorized"
	}`, cookieA, origin)
	var webTgt handlers.ProjectTargetDTO
	if err := json.Unmarshal(webRec.Body.Bytes(), &webTgt); err != nil {
		t.Fatalf("decode webTgt: %v", err)
	}

	repoRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type": "github_repo",
		"name": "Alice Repo",
		"repo_url": "https://github.com/org/repo",
		"authorization_status": "declared_authorized"
	}`, cookieA, origin)
	var repoTgt handlers.ProjectTargetDTO
	if err := json.Unmarshal(repoRec.Body.Bytes(), &repoTgt); err != nil {
		t.Fatalf("decode repoTgt: %v", err)
	}

	validWebBody := `{
		"allowed_hosts":["staging.example.test"],
		"include_paths":["/*"],
		"exclude_paths":[],
		"allowed_methods":["GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":10,
		"max_crawl_depth":3,
		"privacy_level":"standard"
	}`

	// Unauthenticated -> 401, cross-account -> 403, missing target -> 404, invalid UUID -> 400, bad origin -> 403.
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/targets/"+webTgt.ID+"/scope", "", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET scope = %d, want 401", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/targets/"+webTgt.ID+"/scope", "", cookieB, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-account GET scope = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", validWebBody, cookieB, origin); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-account PUT scope = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/targets/00000000-0000-4000-8000-000000000999/scope", "", cookieA, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing target GET scope = %d, want 404", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/not-a-uuid/scope", validWebBody, cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid UUID PUT scope = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", validWebBody, cookieA, "https://evil.attacker.example"); rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF bad origin PUT scope = %d, want 403", rec.Code)
	}

	// E3-T04 accepts allow_auto_register & consent_policy on web_url targets and rejects unknown fields / invalid consent_policy.
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", `{
		"allowed_hosts":["staging.example.test"],
		"include_paths":["/*"],
		"exclude_paths":[],
		"allowed_methods":["GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":10,
		"max_crawl_depth":3,
		"privacy_level":"standard",
		"allow_auto_register":true,
		"consent_policy":"explicit_required_only"
	}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("valid E3-T04 auto-register scope update status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", `{
		"allowed_hosts":["staging.example.test"],
		"include_paths":["/*"],
		"exclude_paths":[],
		"allowed_methods":["GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":10,
		"max_crawl_depth":3,
		"privacy_level":"standard",
		"consent_policy":"auto_accept_everything"
	}`, cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid consent_policy status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+repoTgt.ID+"/scope", `{
		"allowed_hosts":["github.com"],
		"include_paths":["/*"],
		"exclude_paths":[],
		"allowed_methods":["GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":10,
		"max_crawl_depth":3,
		"privacy_level":"standard",
		"allow_auto_register":true
	}`, cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("allow_auto_register=true on github_repo status = %d, want 422", rec.Code)
	}

	// Negative 400 validation errors on web target.
	neg400 := []struct {
		name string
		body string
	}{
		{"empty allowed_hosts", `{"allowed_hosts":[],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"invalid http method TRACE", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["TRACE"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"invalid privacy_level", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"internal_only"}`},
		{"rps 0", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":0,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"rps 101", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":101,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"depth 0", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":0,"privacy_level":"standard"}`},
		{"depth 11", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":11,"privacy_level":"standard"}`},
		{"path missing leading slash", `{"allowed_hosts":["staging.example.test"],"include_paths":["api/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
	}
	for _, tc := range neg400 {
		rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", tc.body, cookieA, origin)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Negative 422 policy rejections on web target.
	negWeb422 := []struct {
		name string
		body string
	}{
		{"host outside target", `{"allowed_hosts":["evil.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"wildcard host", `{"allowed_hosts":["*.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"ssrf loopback", `{"allowed_hosts":["127.0.0.1"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"ssrf metadata", `{"allowed_hosts":["169.254.169.254"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"path traversal include", `{"allowed_hosts":["staging.example.test"],"include_paths":["/api/../secret"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"path traversal encoded exclude", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":["/%2e%2e/etc"],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"}`},
		{"repo config on web target", `{"allowed_hosts":["staging.example.test"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"repo_max_size_mb":50,"privacy_level":"standard"}`},
	}
	for _, tc := range negWeb422 {
		rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", tc.body, cookieA, origin)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: status = %d, want 422; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Negative checks on GitHub target (numeric bounds 400 + inconsistent web config 422).
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+repoTgt.ID+"/scope", `{
		"allowed_hosts":["github.com"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],
		"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"repo_max_size_mb":101,"privacy_level":"standard"
	}`, cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("repo_max_size_mb=101 status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+repoTgt.ID+"/scope", `{
		"allowed_hosts":["github.com"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET"],
		"allow_active_scan":true,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"
	}`, cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("allow_active_scan=true on github status = %d, want 422", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+repoTgt.ID+"/scope", `{
		"allowed_hosts":["github.com"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET","POST"],
		"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard"
	}`, cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST method on github status = %d, want 422", rec.Code)
	}
}

func TestScopeEdgeCasesPrivateLabArchivedConcurrencyAndRollback(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "scope-edge@sentriq.local", "Scope Edge QA", true, "")
	proj := createTestProject(t, h, cookieA, "Scope Edge Project")

	labCreateRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Lab Shop",
		"web_url": "http://dummy-shop.lab:3000",
		"authorization_status": "declared_authorized",
		"is_private_lab": true,
		"private_lab_endpoints": [{"host": "dummy-shop.lab", "ip": "172.29.0.10", "port": 3000}]
	}`, cookieA, origin)
	if labCreateRec.Code != http.StatusCreated {
		t.Fatalf("create lab target status = %d; body=%s", labCreateRec.Code, labCreateRec.Body.String())
	}
	var labTgt handlers.ProjectTargetDTO
	if err := json.Unmarshal(labCreateRec.Body.Bytes(), &labTgt); err != nil {
		t.Fatalf("decode labTgt: %v", err)
	}

	// Private lab scope rejects unregistered lab IP and accepts registered host:port with duplicates/empty include_paths/upper bounds.
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+labTgt.ID+"/scope", `{
		"allowed_hosts":["172.29.0.99:3000"],
		"include_paths":["/*"],
		"exclude_paths":[],
		"allowed_methods":["GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":10,
		"max_crawl_depth":3,
		"privacy_level":"standard"
	}`, cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unregistered lab IP in scope status = %d, want 422", rec.Code)
	}

	edgeOK := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+labTgt.ID+"/scope", `{
		"allowed_hosts":["dummy-shop.lab:3000", "DUMMY-SHOP.LAB:3000"],
		"include_paths":[],
		"exclude_paths":["/logout", "/logout"],
		"allowed_methods":["GET", "POST", "GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":100,
		"max_crawl_depth":10,
		"privacy_level":"standard"
	}`, cookieA, origin)
	if edgeOK.Code != http.StatusOK {
		t.Fatalf("private lab scope update status = %d, want 200; body=%s", edgeOK.Code, edgeOK.Body.String())
	}
	var edgeRes handlers.UpdateScopeResponseDTO
	if err := json.Unmarshal(edgeOK.Body.Bytes(), &edgeRes); err != nil {
		t.Fatalf("decode edgeRes: %v", err)
	}
	if !slices.Equal(edgeRes.Scope.AllowedHosts, []string{"dummy-shop.lab:3000"}) ||
		len(edgeRes.Scope.IncludePaths) != 0 ||
		!slices.Equal(edgeRes.Scope.ExcludePaths, []string{"/logout"}) ||
		edgeRes.Scope.MaxRequestsPerSec != 100 ||
		edgeRes.Scope.MaxCrawlDepth != 10 {
		t.Fatalf("unexpected edge scope normalization: %+v", edgeRes.Scope)
	}

	// Audit transaction rollback leaves DB unchanged.
	injectedErr := errors.New("audit write failure")
	brokenScopeSvc, err := scope.NewService(h.db, h.scopeRepo, h.targetRepo, failingAuditRecorder{err: injectedErr}, h.targetPolicy)
	if err != nil {
		t.Fatalf("NewService broken scope: %v", err)
	}
	if _, err := brokenScopeSvc.Update(ctx, scope.ActorContext{UserID: userA.ID}, labTgt.ID, scope.UpdateInput{
		AllowedHosts:      []string{"dummy-shop.lab:3000"},
		IncludePaths:      []string{"/should-rollback"},
		ExcludePaths:      []string{},
		AllowedMethods:    []string{"GET"},
		AllowActiveScan:   true,
		MaxRequestsPerSec: 1,
		MaxCrawlDepth:     1,
		PrivacyLevel:      scope.PrivacyConfidential,
	}); !errors.Is(err, injectedErr) {
		t.Fatalf("expected injected audit error, got %v", err)
	}
	var persistedPrivacy string
	var persistedRPS int
	if err := h.db.QueryRowContext(ctx,
		`SELECT privacy_level, max_requests_per_sec FROM target_scopes WHERE target_id = $1::uuid`, labTgt.ID).
		Scan(&persistedPrivacy, &persistedRPS); err != nil {
		t.Fatalf("query persisted scope after rollback: %v", err)
	}
	if persistedPrivacy != scope.PrivacyStandard || persistedRPS != 100 {
		t.Fatalf("rollback failed to preserve prior state: privacy=%q rps=%d", persistedPrivacy, persistedRPS)
	}

	// Concurrent scope updates (10 goroutines) complete cleanly without race or hash-chain fork.
	const contenders = 10
	start := make(chan struct{})
	codes := make(chan int, contenders)
	var wg sync.WaitGroup
	for i := 0; i < contenders; i++ {
		rps := 1 + i
		wg.Add(1)
		go func(rate int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf(`{
				"allowed_hosts":["dummy-shop.lab:3000"],
				"include_paths":["/*"],
				"exclude_paths":[],
				"allowed_methods":["GET","POST"],
				"allow_active_scan":false,
				"max_requests_per_sec":%d,
				"max_crawl_depth":1,
				"privacy_level":"standard"
			}`, rate)
			rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+labTgt.ID+"/scope", body, cookieA, origin)
			codes <- rec.Code
		}(rps)
	}
	close(start)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Fatalf("concurrent scope update status = %d, want 200", c)
		}
	}

	// Archived project allows GET /scope (200) and rejects PUT /scope (409).
	archRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/archive", "", cookieA, origin)
	if archRec.Code != http.StatusOK {
		t.Fatalf("archive project failed: %d", archRec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/targets/"+labTgt.ID+"/scope", "", cookieA, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET scope on archived project = %d, want 200", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+labTgt.ID+"/scope", `{
		"allowed_hosts":["dummy-shop.lab:3000"],
		"include_paths":["/*"],
		"exclude_paths":[],
		"allowed_methods":["GET"],
		"allow_active_scan":false,
		"max_requests_per_sec":10,
		"max_crawl_depth":3,
		"privacy_level":"standard"
	}`, cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("PUT scope on archived project = %d, want 409", rec.Code)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed after concurrent/archived scope tests: %v", err)
	}
}
