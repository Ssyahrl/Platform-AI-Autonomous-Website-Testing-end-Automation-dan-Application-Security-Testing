package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/targetaccount"
)

func TestEmailProviderAndTargetAccountsEndToEnd(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "e3t04-owner@sentriq.local", "E3T04 Owner", true, "")
	proj := createTestProject(t, h, cookie, "E3-T04 Vault & Accounts Project")

	mailpitToken := randomAuthCredential(t, "mailpit-tok")
	accountPass := randomAuthCredential(t, "acct-pw")
	rotatedPass := randomAuthCredential(t, "acct-rot")

	// Start real HTTP test server simulating Mailpit (/api/v1/info) and Lab Web Target.
	var mu sync.Mutex
	serverMode := "ok"
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curMode := serverMode
		mu.Unlock()

		if r.URL.Path == "/api/v1/info" {
			if r.Header.Get("Authorization") != "Bearer "+mailpitToken {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid token"}`))
				return
			}
			if curMode == "html_not_json" {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>not mailpit json</html>"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Version":"v1.21.0","Messages":0}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("dummy shop ready"))
	}))
	defer mockServer.Close()

	srvAddr := strings.TrimPrefix(mockServer.URL, "http://")
	h.withTargetAccountOptions(t, targetaccount.WithSafeClientFactory(func(cfg ssrf.ClientConfig) (*ssrf.SafeHTTPClient, error) {
		c, err := ssrf.NewSafeHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
		tr := c.HTTPClient.Transport.(*http.Transport)
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
		}
		return c, nil
	}))

	// 1. GET before creation returns 404.
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/test-email-provider", "", cookie, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("GET unconfigured email provider = %d, want 404", rec.Code)
	}

	// 2. Reject SSRF & invalid provider_kind (422 / 400).
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/projects/"+proj.ID+"/test-email-provider", `{
		"name":"Gmail","provider_kind":"gmail","endpoint_url":"https://gmail.com"
	}`, cookie, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("gmail provider_kind = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/projects/"+proj.ID+"/test-email-provider", `{
		"name":"SSRF Mailpit","provider_kind":"mailpit","endpoint_url":"http://169.254.169.254/api"
	}`, cookie, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("SSRF metadata endpoint = %d, want 422", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/projects/"+proj.ID+"/test-email-provider", `{
		"name":"Insecure Webhook","provider_kind":"sandbox_webhook","endpoint_url":"http://webhook.example.test/otp"
	}`, cookie, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HTTP public sandbox_webhook = %d, want 422", rec.Code)
	}

	// 3. Configure Private Lab Mailpit with bearer credential -> encrypted & masked.
	putProvRec := doAuthRequest(t, h, http.MethodPut, "/api/v1/projects/"+proj.ID+"/test-email-provider", fmt.Sprintf(`{
		"name": "Lab Mailpit",
		"provider_kind": "mailpit",
		"endpoint_url": "http://mailpit.lab:8025",
		"credential": %q,
		"is_private_lab": true,
		"private_lab_endpoints": [{"host": "mailpit.lab", "ip": "172.29.0.20", "port": 8025}],
		"is_enabled": true
	}`, mailpitToken), cookie, origin)
	if putProvRec.Code != http.StatusOK {
		t.Fatalf("PUT test-email-provider = %d; body=%s", putProvRec.Code, putProvRec.Body.String())
	}
	if strings.Contains(putProvRec.Body.String(), mailpitToken) {
		t.Fatal("plaintext email provider credential leaked in PUT response")
	}
	var provDTO handlers.TestEmailProviderDTO
	if err := json.Unmarshal(putProvRec.Body.Bytes(), &provDTO); err != nil {
		t.Fatalf("decode provDTO: %v", err)
	}
	if !provDTO.HasCredentials || provDTO.CredentialsMasked == nil || provDTO.ConnectionStatus != targetaccount.ConnNotTested {
		t.Fatalf("unexpected initial email provider DTO: %+v", provDTO)
	}

	// Edit name without sending credential -> existing credential MUST be retained!
	editProvRec := doAuthRequest(t, h, http.MethodPut, "/api/v1/projects/"+proj.ID+"/test-email-provider", `{
		"name": "Lab Mailpit Renamed",
		"provider_kind": "mailpit",
		"endpoint_url": "http://mailpit.lab:8025",
		"is_private_lab": true,
		"private_lab_endpoints": [{"host": "mailpit.lab", "ip": "172.29.0.20", "port": 8025}],
		"is_enabled": true
	}`, cookie, origin)
	if editProvRec.Code != http.StatusOK {
		t.Fatalf("edit email provider = %d; body=%s", editProvRec.Code, editProvRec.Body.String())
	}

	// 4. Real connection test succeeds when Mailpit returns valid authenticated JSON, and fails on HTML-200 or bad auth.
	testOKRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-email-provider/test", "", cookie, origin)
	if testOKRec.Code != http.StatusOK {
		t.Fatalf("POST test-email-provider/test = %d; body=%s", testOKRec.Code, testOKRec.Body.String())
	}
	var testOKRes handlers.TestEmailProviderTestResponseDTO
	if err := json.Unmarshal(testOKRec.Body.Bytes(), &testOKRes); err != nil {
		t.Fatalf("decode testOKRes: %v", err)
	}
	if !testOKRes.Reachable || testOKRes.ConnectionStatus != targetaccount.ConnConnected {
		t.Fatalf("expected connected status after retained credential check, got %+v", testOKRes)
	}

	mu.Lock()
	serverMode = "html_not_json"
	mu.Unlock()
	testHTMLRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-email-provider/test", "", cookie, origin)
	var testHTMLRes handlers.TestEmailProviderTestResponseDTO
	if err := json.Unmarshal(testHTMLRec.Body.Bytes(), &testHTMLRes); err != nil {
		t.Fatalf("decode testHTMLRes: %v", err)
	}
	if testHTMLRes.Reachable || testHTMLRes.ConnectionStatus != targetaccount.ConnUnavailable {
		t.Fatalf("HTML 200 must NOT be treated as valid Mailpit API: %+v", testHTMLRes)
	}
	mu.Lock()
	serverMode = "ok"
	mu.Unlock()

	// 5. Create two web targets + 1 GitHub target to test Target Accounts & strict scope/target binding.
	webTgt1Rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Lab Shop 1",
		"web_url": "http://shop1.lab:3000",
		"authorization_status": "declared_authorized",
		"is_private_lab": true,
		"private_lab_endpoints": [{"host": "shop1.lab", "ip": "172.29.0.10", "port": 3000}]
	}`, cookie, origin)
	var webTgt1 handlers.ProjectTargetDTO
	_ = json.Unmarshal(webTgt1Rec.Body.Bytes(), &webTgt1)

	webTgt2Rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Lab Shop 2",
		"web_url": "http://shop2.lab:3001",
		"authorization_status": "declared_authorized",
		"is_private_lab": true,
		"private_lab_endpoints": [{"host": "shop2.lab", "ip": "172.29.0.11", "port": 3001}]
	}`, cookie, origin)
	var webTgt2 handlers.ProjectTargetDTO
	_ = json.Unmarshal(webTgt2Rec.Body.Bytes(), &webTgt2)

	repoTgtRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "github_repo",
		"name": "Shop Repo",
		"repo_url": "https://github.com/sentriq/shop",
		"authorization_status": "declared_authorized"
	}`, cookie, origin)
	var repoTgt handlers.ProjectTargetDTO
	_ = json.Unmarshal(repoTgtRec.Body.Bytes(), &repoTgt)

	// Reject creating target account on github_repo target -> 422.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+repoTgt.ID+"/accounts", fmt.Sprintf(`{
		"account_label":"repo_acc","email":"a@b.test","password":%q
	}`, accountPass), cookie, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("account on github_repo = %d, want 422", rec.Code)
	}

	// Create manual target account with encrypted password + profile_data linked to provDTO.ID.
	createAccRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+webTgt1.ID+"/accounts", fmt.Sprintf(`{
		"account_label": "checkout_buyer_01",
		"username": "buyer01",
		"email": "buyer01@mailpit.lab",
		"password": %q,
		"profile_data": {"phone": "+6281234567", "tier": "qa_synthetic"},
		"email_provider_id": %q
	}`, accountPass, provDTO.ID), cookie, origin)
	if createAccRec.Code != http.StatusCreated {
		t.Fatalf("create target account = %d; body=%s", createAccRec.Code, createAccRec.Body.String())
	}
	if strings.Contains(createAccRec.Body.String(), accountPass) || strings.Contains(createAccRec.Body.String(), "+6281234567") {
		t.Fatal("plaintext password or profile_data leaked in POST /accounts response")
	}
	var accDTO handlers.TargetAccountDTO
	if err := json.Unmarshal(createAccRec.Body.Bytes(), &accDTO); err != nil {
		t.Fatalf("decode accDTO: %v", err)
	}
	if accDTO.PasswordMasked != "********" || !accDTO.HasProfileData || accDTO.EmailProviderID == nil || *accDTO.EmailProviderID != provDTO.ID {
		t.Fatalf("unexpected accDTO: %+v", accDTO)
	}

	// Duplicate account_label on same target -> 409 CONFLICT.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+webTgt1.ID+"/accounts", fmt.Sprintf(`{
		"account_label":"checkout_buyer_01","email":"other@mailpit.lab","password":%q
	}`, accountPass), cookie, origin); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate account_label = %d, want 409", rec.Code)
	}

	// Verify authorized scope retrieval works ONLY for exact (owner, projectID, webTgt1.ID) and FAILS for webTgt2.ID!
	mat, err := h.targetAccountSvc.DecryptForAuthorizedTarget(ctx, owner.ID, proj.ID, webTgt1.ID, accDTO.ID)
	if err != nil {
		t.Fatalf("DecryptForAuthorizedTarget valid: %v", err)
	}
	if string(mat.Password) != accountPass || !bytes.Contains(mat.ProfileJSON, []byte("qa_synthetic")) {
		t.Fatal("decrypted material did not match stored secrets")
	}
	mat.Wipe()

	if _, err := h.targetAccountSvc.DecryptForAuthorizedTarget(ctx, owner.ID, proj.ID, webTgt2.ID, accDTO.ID); !errors.Is(err, targetaccount.ErrPolicyRejected) {
		t.Fatalf("expected ErrPolicyRejected when attempting to use account credentials on another target, got %v", err)
	}

	// PATCH metadata with empty password retains existing password; then PATCH with rotated password updates it.
	patchMetaRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/target-accounts/"+accDTO.ID, `{"account_label":"checkout_buyer_primary","password":""}`, cookie, origin)
	if patchMetaRec.Code != http.StatusOK {
		t.Fatalf("PATCH metadata with empty password = %d; body=%s", patchMetaRec.Code, patchMetaRec.Body.String())
	}
	matAfterEmpty, err := h.targetAccountSvc.DecryptForAuthorizedTarget(ctx, owner.ID, proj.ID, webTgt1.ID, accDTO.ID)
	if err != nil || string(matAfterEmpty.Password) != accountPass {
		t.Fatalf("empty password on PATCH failed to retain existing password: err=%v", err)
	}
	matAfterEmpty.Wipe()

	patchPwRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/target-accounts/"+accDTO.ID, fmt.Sprintf(`{"password":%q}`, rotatedPass), cookie, origin)
	if patchPwRec.Code != http.StatusOK {
		t.Fatalf("PATCH rotate password = %d", patchPwRec.Code)
	}
	matRotated, err := h.targetAccountSvc.DecryptForAuthorizedTarget(ctx, owner.ID, proj.ID, webTgt1.ID, accDTO.ID)
	if err != nil || string(matRotated.Password) != rotatedPass {
		t.Fatalf("rotated password mismatch: err=%v", err)
	}
	matRotated.Wipe()

	// Real account test endpoint verifies Vault AAD & target reachability without leaking secrets.
	testAccRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/target-accounts/"+accDTO.ID+"/test", "", cookie, origin)
	if testAccRec.Code != http.StatusOK {
		t.Fatalf("POST /target-accounts/{id}/test = %d; body=%s", testAccRec.Code, testAccRec.Body.String())
	}
	var testAccRes handlers.TargetAccountTestResponseDTO
	_ = json.Unmarshal(testAccRec.Body.Bytes(), &testAccRes)
	if !testAccRes.VaultIntegrity || !testAccRes.TargetReachable {
		t.Fatalf("expected vault_integrity=true & target_reachable=true, got %+v", testAccRes)
	}

	// Auto-register guardrail: 422 when allow_auto_register=false, 409 when allow_auto_register=true (awaiting Phase 4 approvals).
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+webTgt1.ID+"/accounts/register-auto", "", cookie, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("register-auto with allow_auto_register=false = %d, want 422", rec.Code)
	}
	enableAutoRec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt1.ID+"/scope", `{
		"allowed_hosts":["shop1.lab:3000"],"include_paths":["/*"],"exclude_paths":[],"allowed_methods":["GET","POST"],
		"allow_active_scan":false,"max_requests_per_sec":10,"max_crawl_depth":3,"privacy_level":"standard",
		"allow_auto_register":true,"consent_policy":"explicit_required_only"
	}`, cookie, origin)
	if enableAutoRec.Code != http.StatusOK {
		t.Fatalf("enable allow_auto_register = %d", enableAutoRec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+webTgt1.ID+"/accounts/register-auto", "", cookie, origin); rec.Code != http.StatusConflict {
		t.Fatalf("register-auto with allow_auto_register=true = %d, want 409 (requires Phase 4 approval)", rec.Code)
	}

	// Deleting email provider sets email_provider_id = NULL on target_accounts without losing the account!
	delProvRec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/projects/"+proj.ID+"/test-email-provider", "", cookie, origin)
	if delProvRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE email provider = %d, want 204", delProvRec.Code)
	}
	listAccRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/target-accounts", "", cookie, "")
	var listAccRes handlers.TargetAccountsListDTO
	_ = json.Unmarshal(listAccRec.Body.Bytes(), &listAccRes)
	if len(listAccRes.Items) != 1 || listAccRes.Items[0].EmailProviderID != nil {
		t.Fatalf("expected 1 account with nil email_provider_id after provider delete, got %+v", listAccRes.Items)
	}

	// Revoke account -> blocks decryption & updates -> then DELETE removes account.
	revRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/target-accounts/"+accDTO.ID+"/revoke", "", cookie, origin)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke account = %d", revRec.Code)
	}
	if _, err := h.targetAccountSvc.DecryptForAuthorizedTarget(ctx, owner.ID, proj.ID, webTgt1.ID, accDTO.ID); !errors.Is(err, targetaccount.ErrPolicyRejected) {
		t.Fatalf("expected revoked account decryption to be rejected, got %v", err)
	}
	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/target-accounts/"+accDTO.ID, "", cookie, origin); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE account = %d, want 204", rec.Code)
	}

	// Verify zero secret leaks in logs or audit trail and valid SHA-256 hash chain.
	logs := h.logBuf.String()
	for _, sec := range []string{mailpitToken, accountPass, rotatedPass} {
		if strings.Contains(logs, sec) {
			t.Fatal("secret leaked into slog output")
		}
	}
	projFilter := proj.ID
	audits, err := h.auditSvc.List(ctx, auditlog.Filter{ProjectID: &projFilter, Page: 1, Limit: 100})
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	for _, entry := range audits.Items {
		rawMeta, _ := json.Marshal(entry.Metadata)
		for _, sec := range []string{mailpitToken, accountPass, rotatedPass} {
			if strings.Contains(string(rawMeta), sec) {
				t.Fatalf("secret leaked into audit_logs (%s)", entry.EventType)
			}
		}
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}

func TestTargetAccountCrossUserAndCrossProjectIsolation(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "ta-alice@sentriq.local", "Alice QA", true, "")
	userB, cookieB := seedAndLoginQAUser(t, h, "ta-bob@sentriq.local", "Bob QA", false, userA.ID)

	projA := createTestProject(t, h, cookieA, "Alice Accounts Project")
	projB := createTestProject(t, h, cookieB, "Bob Accounts Project")

	// Bob creates an email provider in Project B.
	provBRec := doAuthRequest(t, h, http.MethodPut, "/api/v1/projects/"+projB.ID+"/test-email-provider", `{
		"name":"Bob Webhook","provider_kind":"sandbox_webhook","endpoint_url":"https://otp.bob.example.test/hook"
	}`, cookieB, origin)
	var provB handlers.TestEmailProviderDTO
	_ = json.Unmarshal(provBRec.Body.Bytes(), &provB)

	// Alice creates web target + account in Project A.
	tgtARec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type":"web_url","name":"Alice App","web_url":"https://app.alice.example.test","authorization_status":"declared_authorized"
	}`, cookieA, origin)
	var tgtA handlers.ProjectTargetDTO
	_ = json.Unmarshal(tgtARec.Body.Bytes(), &tgtA)

	// Alice attempting to reference Bob's email_provider_id across projects -> 422!
	pwA := randomAuthCredential(t, "alice-pw")
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+tgtA.ID+"/accounts", fmt.Sprintf(`{
		"account_label":"cross_prov","email":"a@alice.test","password":%q,"email_provider_id":%q
	}`, pwA, provB.ID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project email_provider_id = %d, want 422", rec.Code)
	}

	accARec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+tgtA.ID+"/accounts", fmt.Sprintf(`{
		"account_label":"alice_acc","email":"a@alice.test","password":%q
	}`, pwA), cookieA, origin)
	var accA handlers.TargetAccountDTO
	_ = json.Unmarshal(accARec.Body.Bytes(), &accA)

	// Bob blocked 403 across every Alice resource!
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/test-email-provider", ""},
		{http.MethodPut, "/api/v1/projects/" + projA.ID + "/test-email-provider", `{"name":"X","provider_kind":"sandbox_webhook","endpoint_url":"https://x.test"}`},
		{http.MethodPost, "/api/v1/projects/" + projA.ID + "/test-email-provider/test", ""},
		{http.MethodDelete, "/api/v1/projects/" + projA.ID + "/test-email-provider", ""},
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/target-accounts", ""},
		{http.MethodPost, "/api/v1/targets/" + tgtA.ID + "/accounts", `{"account_label":"x","email":"x@y.test","password":"secret"}`},
		{http.MethodPatch, "/api/v1/target-accounts/" + accA.ID, `{"account_label":"pwned"}`},
		{http.MethodPost, "/api/v1/target-accounts/" + accA.ID + "/test", ""},
		{http.MethodPost, "/api/v1/target-accounts/" + accA.ID + "/revoke", ""},
		{http.MethodDelete, "/api/v1/target-accounts/" + accA.ID, ""},
	} {
		rec := doAuthRequest(t, h, tc.method, tc.path, tc.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("IDOR %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}

	if _, err := h.targetAccountSvc.DecryptForAuthorizedTarget(ctx, userB.ID, projA.ID, tgtA.ID, accA.ID); !errors.Is(err, targetaccount.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob attempts Vault decryption on Alice account, got %v", err)
	}
}
