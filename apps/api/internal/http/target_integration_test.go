package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

type stubSSRFResolver struct {
	records map[string][]netip.Addr
	err     error
}

func (s stubSSRFResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if s.err != nil {
		return nil, s.err
	}
	if ips, ok := s.records[host]; ok {
		return ips, nil
	}
	return nil, errors.New("nxdomain")
}

func createTestProject(t *testing.T, h *authTestHarness, cookie *http.Cookie, name string) handlers.ProjectDTO {
	t.Helper()
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects",
		fmt.Sprintf(`{"name":%q,"description":"Target integration project"}`, name),
		cookie, "http://127.0.0.1:5173")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create project %q failed: status=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var proj handlers.ProjectDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &proj); err != nil {
		t.Fatalf("decode project: %v", err)
	}
	return proj
}

func TestTargetCRUDVaultAndAuditIntegration(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	_, cookie := seedAndLoginQAUser(t, h, "targets-owner@sentriq.local", "Targets QA", true, "")
	proj := createTestProject(t, h, cookie, "Target Lifecycle Project")

	secretBearer := randomAuthCredential(t, "bearer")
	secretPAT := randomAuthCredential(t, "pat")

	// 1. Create standard web_url target with bearer auth_config.
	webPayload := fmt.Sprintf(`{
		"target_type": "web_url",
		"name": "Staging Web",
		"web_url": "https://Staging.Example.Test:8443/app",
		"authorization_status": "declared_authorized",
		"authorization_note": "Ticket KP-102",
		"is_private_lab": false,
		"private_lab_endpoints": [],
		"auth_config": {
			"type": "bearer",
			"token": %q
		}
	}`, secretBearer)
	webRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", webPayload, cookie, origin)
	if webRec.Code != http.StatusCreated {
		t.Fatalf("create web target status = %d, want 201; body=%s", webRec.Code, webRec.Body.String())
	}
	if strings.Contains(webRec.Body.String(), secretBearer) {
		t.Fatal("plaintext bearer token leaked in POST /targets response")
	}

	var webTarget handlers.ProjectTargetDTO
	if err := json.Unmarshal(webRec.Body.Bytes(), &webTarget); err != nil {
		t.Fatalf("decode web target: %v", err)
	}
	if webTarget.WebURL == nil || *webTarget.WebURL != "https://staging.example.test:8443/app" {
		t.Fatalf("expected canonicalized lowercase host web_url, got %v", webTarget.WebURL)
	}
	if !webTarget.HasAuthConfig || webTarget.ValidationStatus != target.ValidationValid || webTarget.LastValidatedAt != nil {
		t.Fatalf("unexpected web target state: %+v", webTarget)
	}

	// Verify Credential Vault AES-256-GCM + AAD binding directly against PostgreSQL bytes.
	var encBytes, nonceBytes []byte
	if err := h.db.QueryRowContext(ctx, `SELECT auth_config_encrypted, auth_config_nonce FROM project_targets WHERE id = $1::uuid`, webTarget.ID).
		Scan(&encBytes, &nonceBytes); err != nil {
		t.Fatalf("query encrypted auth_config: %v", err)
	}
	if len(encBytes) == 0 || len(nonceBytes) != crypto.NonceSize {
		t.Fatalf("unexpected encrypted column lengths: enc=%d nonce=%d", len(encBytes), len(nonceBytes))
	}
	if strings.Contains(string(encBytes), secretBearer) {
		t.Fatal("plaintext bearer secret found inside database auth_config_encrypted")
	}
	decrypted, err := h.vault.Decrypt(encBytes, nonceBytes, crypto.AADContext{
		Table:     crypto.TableProjectTargets,
		RecordID:  webTarget.ID,
		ProjectID: proj.ID,
	})
	if err != nil {
		t.Fatalf("Vault.Decrypt with valid AAD failed: %v", err)
	}
	if !strings.Contains(string(decrypted), secretBearer) {
		t.Fatal("decrypted payload missing original secret token")
	}
	crypto.ZeroBytes(decrypted)

	// Cross-row and cross-project AAD swap must fail decryption.
	if _, err := h.vault.Decrypt(encBytes, nonceBytes, crypto.AADContext{
		Table:     crypto.TableProjectTargets,
		RecordID:  "11111111-1111-4111-8111-111111111111",
		ProjectID: proj.ID,
	}); err == nil {
		t.Fatal("expected Vault.Decrypt to reject mismatched RecordID AAD")
	}
	if _, err := h.vault.Decrypt(encBytes, nonceBytes, crypto.AADContext{
		Table:     crypto.TableProjectTargets,
		RecordID:  webTarget.ID,
		ProjectID: "22222222-2222-4222-8222-222222222222",
	}); err == nil {
		t.Fatal("expected Vault.Decrypt to reject mismatched ProjectID AAD")
	}

	// Verify default 1:1 target_scopes was created atomically with allowed_hosts=["staging.example.test:8443"].
	var allowedHostsJSON string
	if err := h.db.QueryRowContext(ctx, `SELECT allowed_hosts::text FROM target_scopes WHERE target_id = $1::uuid`, webTarget.ID).
		Scan(&allowedHostsJSON); err != nil {
		t.Fatalf("query default target_scopes: %v", err)
	}
	if !strings.Contains(allowedHostsJSON, "staging.example.test:8443") {
		t.Fatalf("expected default allowed_hosts to contain canonical host:port, got %s", allowedHostsJSON)
	}

	// 2. Create GitHub repository target with read-only PAT.
	repoPayload := fmt.Sprintf(`{
		"target_type": "github_repo",
		"name": "Shop Backend Repo",
		"repo_url": "https://github.com/Sentriq/Demo-Repo/",
		"default_branch": "main",
		"authorization_status": "declared_authorized",
		"authorization_note": "Read-only audit",
		"auth_config": {
			"type": "github_pat_ro",
			"token": %q
		}
	}`, secretPAT)
	repoRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", repoPayload, cookie, origin)
	if repoRec.Code != http.StatusCreated {
		t.Fatalf("create github target status = %d, want 201; body=%s", repoRec.Code, repoRec.Body.String())
	}
	if strings.Contains(repoRec.Body.String(), secretPAT) {
		t.Fatal("plaintext github PAT leaked in response")
	}
	var repoTarget handlers.ProjectTargetDTO
	if err := json.Unmarshal(repoRec.Body.Bytes(), &repoTarget); err != nil {
		t.Fatalf("decode repo target: %v", err)
	}
	if repoTarget.RepoURL == nil || *repoTarget.RepoURL != "https://github.com/Sentriq/Demo-Repo" {
		t.Fatalf("unexpected repo_url canonicalization: %v", repoTarget.RepoURL)
	}

	// 3. Create Authorized Private Lab target even while container is NOT running (Structural Validation First).
	labPayload := `{
		"target_type": "web_url",
		"name": "Dummy Vulnerable Shop (Lab)",
		"web_url": "http://dummy-shop.lab:3000/login",
		"authorization_status": "declared_authorized",
		"authorization_note": "Isolated Docker network sentriq-lab-targets",
		"is_private_lab": true,
		"private_lab_endpoints": [
			{"host": "dummy-shop.lab", "ip": "172.29.0.10", "port": 3000}
		]
	}`
	labRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", labPayload, cookie, origin)
	if labRec.Code != http.StatusCreated {
		t.Fatalf("create private lab target status = %d, want 201; body=%s", labRec.Code, labRec.Body.String())
	}
	var labTarget handlers.ProjectTargetDTO
	if err := json.Unmarshal(labRec.Body.Bytes(), &labTarget); err != nil {
		t.Fatalf("decode lab target: %v", err)
	}
	if !labTarget.IsPrivateLab || len(labTarget.PrivateLabEndpoints) != 1 || labTarget.ValidationStatus != target.ValidationValid || labTarget.LastValidatedAt != nil {
		t.Fatalf("unexpected private lab target: %+v", labTarget)
	}

	// 4. List targets in project -> 3 targets, zero plaintext secrets.
	listRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/targets", "", cookie, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /projects/{id}/targets status = %d; body=%s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), secretBearer) || strings.Contains(listRec.Body.String(), secretPAT) {
		t.Fatal("plaintext credentials leaked in list response")
	}
	var listRes handlers.ProjectTargetsListDTO
	if err := json.Unmarshal(listRec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("decode list targets: %v", err)
	}
	if len(listRes.Items) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(listRes.Items))
	}

	// Project detail targets_count matches 3 live rows.
	projDetailRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID, "", cookie, "")
	var projDetail handlers.ProjectDetailDTO
	if err := json.Unmarshal(projDetailRec.Body.Bytes(), &projDetail); err != nil {
		t.Fatalf("decode project detail: %v", err)
	}
	if projDetail.TargetsCount != 3 {
		t.Fatalf("expected targets_count = 3, got %d", projDetail.TargetsCount)
	}

	// 5. PATCH target: update name + rotate secret token + verify empty invalidated_approval_ids.
	rotatedToken := randomAuthCredential(t, "rotated")
	patchPayload := fmt.Sprintf(`{"name":"Staging Web Updated","auth_config":{"type":"bearer","token":%q}}`, rotatedToken)
	patchRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+webTarget.ID, patchPayload, cookie, origin)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /targets/{id} status = %d, want 200; body=%s", patchRec.Code, patchRec.Body.String())
	}
	if strings.Contains(patchRec.Body.String(), rotatedToken) {
		t.Fatal("rotated plaintext secret leaked in PATCH response")
	}
	var patchRes handlers.TargetUpdateResponseDTO
	if err := json.Unmarshal(patchRec.Body.Bytes(), &patchRes); err != nil {
		t.Fatalf("decode patch response: %v", err)
	}
	if patchRes.Target.Name != "Staging Web Updated" || patchRes.InvalidatedApprovalIDs == nil {
		t.Fatalf("unexpected patch response: %+v", patchRes)
	}

	// 6. DELETE target -> 204 and cascades target_scopes.
	delRec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/targets/"+repoTarget.ID, "", cookie, origin)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /targets/{id} status = %d, want 204; body=%s", delRec.Code, delRec.Body.String())
	}
	var remaining int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM project_targets WHERE id = $1::uuid`, repoTarget.ID).Scan(&remaining); err != nil {
		t.Fatalf("verify target deleted: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("expected deleted target count 0, got %d", remaining)
	}

	// Verify logs and audit metadata contain zero plaintext credentials and chain verifies cleanly.
	logs := h.logBuf.String()
	for _, secret := range []string{secretBearer, secretPAT, rotatedToken} {
		if strings.Contains(logs, secret) {
			t.Fatal("plaintext credential leaked in slog output")
		}
	}
	projFilter := proj.ID
	auditEntries, err := h.auditSvc.List(ctx, auditlog.Filter{ProjectID: &projFilter, Page: 1, Limit: 50})
	if err != nil {
		t.Fatalf("auditSvc.List: %v", err)
	}
	for _, entry := range auditEntries.Items {
		metaJSON, _ := json.Marshal(entry.Metadata)
		for _, secret := range []string{secretBearer, secretPAT, rotatedToken} {
			if strings.Contains(string(metaJSON), secret) {
				t.Fatalf("plaintext credential leaked in audit_logs metadata (%s)", entry.EventType)
			}
		}
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}

func TestTargetConnectivityVsStructuralValidation(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	_, cookie := seedAndLoginQAUser(t, h, "validate-qa@sentriq.local", "Validate QA", true, "")
	proj := createTestProject(t, h, cookie, "Connectivity vs Config Project")

	// Local test listener simulating a reachable target and a redirect-to-metadata trap.
	var mode string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curMode := mode
		mu.Unlock()
		if curMode == "redirect_metadata" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Create private lab target pointing to 172.29.0.10:3000 while lab container is offline.
	createRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Offline Lab Target",
		"web_url": "http://dummy-shop.lab:3000/health",
		"authorization_status": "declared_authorized",
		"is_private_lab": true,
		"private_lab_endpoints": [{"host": "dummy-shop.lab", "ip": "172.29.0.10", "port": 3000}]
	}`, cookie, origin)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create lab target status = %d; body=%s", createRec.Code, createRec.Body.String())
	}
	var labTarget handlers.ProjectTargetDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &labTarget); err != nil {
		t.Fatalf("decode labTarget: %v", err)
	}

	// 1. Offline lab container: SafeHTTPClient returns KindDialFailed (simulated via short unreachable factory).
	h.withTargetOptions(t, target.WithSafeClientFactory(func(cfg ssrf.ClientConfig) (*ssrf.SafeHTTPClient, error) {
		cfg.DialTimeout = 50 * time.Millisecond
		cfg.RequestTimeout = 100 * time.Millisecond
		c, err := ssrf.NewSafeHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
		// Force deterministic dial refused against a closed loopback socket ONLY inside SafeHTTPClient's transport
		// AFTER ResolveAndValidateHost has enforced private-lab pinning.
		tr := c.HTTPClient.Transport.(*http.Transport)
		tr.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connect: connection refused")
		}
		return c, nil
	}))

	offlineRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+labTarget.ID+"/validate", "", cookie, origin)
	if offlineRec.Code != http.StatusOK {
		t.Fatalf("validate offline lab target status = %d, want 200; body=%s", offlineRec.Code, offlineRec.Body.String())
	}
	var offlineRes handlers.TargetValidationResponseDTO
	if err := json.Unmarshal(offlineRec.Body.Bytes(), &offlineRes); err != nil {
		t.Fatalf("decode offlineRes: %v", err)
	}
	if offlineRes.ValidationStatus != target.ValidationValid {
		t.Fatalf("expected validation_status=valid for structurally valid offline lab, got %q", offlineRes.ValidationStatus)
	}
	if offlineRes.Details["connectivity_status"] != target.ConnectivityUnreachable {
		t.Fatalf("expected connectivity_status=unreachable, got %v (must NOT falsely mark reachable)", offlineRes.Details["connectivity_status"])
	}

	// 2. Reachable lab container: SafeHTTPClient connects cleanly -> connectivity_status = reachable.
	mu.Lock()
	mode = "ok"
	mu.Unlock()
	h.withTargetOptions(t, target.WithSafeClientFactory(func(cfg ssrf.ClientConfig) (*ssrf.SafeHTTPClient, error) {
		c, err := ssrf.NewSafeHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
		tr := c.HTTPClient.Transport.(*http.Transport)
		srvAddr := strings.TrimPrefix(srv.URL, "http://")
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
		}
		return c, nil
	}))

	onlineRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+labTarget.ID+"/validate", "", cookie, origin)
	if onlineRec.Code != http.StatusOK {
		t.Fatalf("validate online lab target status = %d, want 200; body=%s", onlineRec.Code, onlineRec.Body.String())
	}
	var onlineRes handlers.TargetValidationResponseDTO
	if err := json.Unmarshal(onlineRec.Body.Bytes(), &onlineRes); err != nil {
		t.Fatalf("decode onlineRes: %v", err)
	}
	if onlineRes.ValidationStatus != target.ValidationValid || onlineRes.Details["connectivity_status"] != target.ConnectivityReachable {
		t.Fatalf("expected reachable outcome, got %+v", onlineRes)
	}

	// 3. Redirect trap to cloud metadata (169.254.169.254) during /validate -> SafeHTTPClient CheckRedirect blocks -> 422 & DB validation_status='invalid'.
	mu.Lock()
	mode = "redirect_metadata"
	mu.Unlock()
	redirRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+labTarget.ID+"/validate", "", cookie, origin)
	if redirRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("redirect-to-metadata status = %d, want 422; body=%s", redirRec.Code, redirRec.Body.String())
	}
	var dbStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT validation_status FROM project_targets WHERE id = $1::uuid`, labTarget.ID).Scan(&dbStatus); err != nil {
		t.Fatalf("query db validation_status: %v", err)
	}
	if dbStatus != target.ValidationInvalid {
		t.Fatalf("expected DB validation_status='invalid' after SSRF redirect, got %q", dbStatus)
	}

	// 4. Mixed public + private DNS resolution on standard web target -> blocked -> 422 & validation_status='invalid'.
	publicRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Mixed DNS Target",
		"web_url": "https://rebind.example.test/",
		"authorization_status": "declared_authorized"
	}`, cookie, origin)
	if publicRec.Code != http.StatusCreated {
		t.Fatalf("create public target failed: %d", publicRec.Code)
	}
	var pubTarget handlers.ProjectTargetDTO
	if err := json.Unmarshal(publicRec.Body.Bytes(), &pubTarget); err != nil {
		t.Fatalf("decode pubTarget: %v", err)
	}

	h.withTargetOptions(t, target.WithResolver(stubSSRFResolver{
		records: map[string][]netip.Addr{
			"rebind.example.test": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("127.0.0.1"),
			},
		},
	}))
	mixedRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+pubTarget.ID+"/validate", "", cookie, origin)
	if mixedRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mixed public+private DNS status = %d, want 422; body=%s", mixedRec.Code, mixedRec.Body.String())
	}
	if err := h.db.QueryRowContext(ctx, `SELECT validation_status FROM project_targets WHERE id = $1::uuid`, pubTarget.ID).Scan(&dbStatus); err != nil {
		t.Fatalf("query pubTarget validation_status: %v", err)
	}
	if dbStatus != target.ValidationInvalid {
		t.Fatalf("expected validation_status='invalid' for mixed DNS, got %q", dbStatus)
	}

	// 5. Revoked target refuses outbound validation probe -> 422.
	patchRevoke := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+pubTarget.ID, `{"authorization_status":"revoked"}`, cookie, origin)
	if patchRevoke.Code != http.StatusOK {
		t.Fatalf("revoke target failed: %d", patchRevoke.Code)
	}
	revokedValidate := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+pubTarget.ID+"/validate", "", cookie, origin)
	if revokedValidate.Code != http.StatusUnprocessableEntity {
		t.Fatalf("validate revoked target status = %d, want 422", revokedValidate.Code)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}

func TestTargetSSRFAndPrivateLabNegativeBoundaries(t *testing.T) {
	h := setupAuthHarness(t, false)
	origin := "http://127.0.0.1:5173"
	_, cookie := seedAndLoginQAUser(t, h, "ssrf-guard@sentriq.local", "SSRF Guard QA", true, "")
	proj := createTestProject(t, h, cookie, "SSRF Guard Project")

	rejected422 := []struct {
		name    string
		payload string
	}{
		{"localhost", `{"target_type":"web_url","name":"Local","web_url":"http://localhost:8080","authorization_status":"declared_authorized"}`},
		{"loopback ipv4", `{"target_type":"web_url","name":"Loopback","web_url":"http://127.0.0.1:8080","authorization_status":"declared_authorized"}`},
		{"cloud metadata", `{"target_type":"web_url","name":"Metadata","web_url":"http://169.254.169.254/latest/meta-data/","authorization_status":"declared_authorized"}`},
		{"integer obfuscated ip", `{"target_type":"web_url","name":"Int IP","web_url":"http://2130706433/","authorization_status":"declared_authorized"}`},
		{"octal obfuscated ip", `{"target_type":"web_url","name":"Octal IP","web_url":"http://0177.0.0.1/","authorization_status":"declared_authorized"}`},
		{"hex obfuscated ip", `{"target_type":"web_url","name":"Hex IP","web_url":"http://0x7f.0.0.1/","authorization_status":"declared_authorized"}`},
		{"ipv4 mapped ipv6 loopback", `{"target_type":"web_url","name":"V4Mapped","web_url":"http://[::ffff:127.0.0.1]/","authorization_status":"declared_authorized"}`},
		{"userinfo in url", `{"target_type":"web_url","name":"Userinfo","web_url":"https://user:pass@example.com/","authorization_status":"declared_authorized"}`},
		{"fragment in url", `{"target_type":"web_url","name":"Fragment","web_url":"https://example.com/#sec","authorization_status":"declared_authorized"}`},
		{"invalid hostname", `{"target_type":"web_url","name":"Bad Host","web_url":"https://invalid_host!.example/","authorization_status":"declared_authorized"}`},
		{"github http scheme", `{"target_type":"github_repo","name":"GH HTTP","repo_url":"http://github.com/org/repo","authorization_status":"declared_authorized"}`},
		{"github wrong host", `{"target_type":"github_repo","name":"GH Evil","repo_url":"https://gitlab.com/org/repo","authorization_status":"declared_authorized"}`},
		{"github missing repo segment", `{"target_type":"github_repo","name":"GH Short","repo_url":"https://github.com/org","authorization_status":"declared_authorized"}`},
		{"github private lab", `{"target_type":"github_repo","name":"GH Lab","repo_url":"https://github.com/org/repo","authorization_status":"declared_authorized","is_private_lab":true}`},
		{"private lab empty endpoints", `{"target_type":"web_url","name":"Lab Empty","web_url":"http://dummy.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[]}`},
		{"private lab outside cidr", `{"target_type":"web_url","name":"Lab Outside","web_url":"http://dummy.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"10.0.0.10","port":3000}]}`},
		{"private lab worker subnet", `{"target_type":"web_url","name":"Lab Worker","web_url":"http://dummy.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"172.28.0.10","port":3000}]}`},
		{"private lab network addr .0", `{"target_type":"web_url","name":"Lab Net","web_url":"http://dummy.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"172.29.0.0","port":3000}]}`},
		{"private lab gateway .1", `{"target_type":"web_url","name":"Lab GW","web_url":"http://dummy.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"172.29.0.1","port":3000}]}`},
		{"private lab broadcast .255", `{"target_type":"web_url","name":"Lab Bcast","web_url":"http://dummy.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"172.29.0.255","port":3000}]}`},
		{"private lab forbidden port 5432", `{"target_type":"web_url","name":"Lab PG","web_url":"http://dummy.lab:5432","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"172.29.0.10","port":5432}]}`},
		{"private lab unregistered host mismatch", `{"target_type":"web_url","name":"Lab Mismatch","web_url":"http://other.lab:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":"dummy.lab","ip":"172.29.0.10","port":3000}]}`},
	}

	for _, tc := range rejected422 {
		t.Run(tc.name, func(t *testing.T) {
			rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", tc.payload, cookie, origin)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("%s: status = %d, want 422; body=%s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Boundary CIDR .2 and .254 MUST succeed.
	for _, tc := range []struct {
		name string
		ip   string
	}{
		{"boundary_first_usable", "172.29.0.2"},
		{"boundary_last_usable", "172.29.0.254"},
	} {
		payload := fmt.Sprintf(`{"target_type":"web_url","name":%q,"web_url":"http://%s:3000","authorization_status":"declared_authorized","is_private_lab":true,"private_lab_endpoints":[{"host":%q,"ip":%q,"port":3000}]}`,
			tc.name, tc.ip, tc.ip, tc.ip)
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", payload, cookie, origin)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status = %d, want 201; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestTargetOwnershipDuplicatesConcurrencyAndRollback(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "t-alice@sentriq.local", "Alice QA", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "t-bob@sentriq.local", "Bob QA", false, userA.ID)

	projA := createTestProject(t, h, cookieA, "Alice Project")
	projB := createTestProject(t, h, cookieB, "Bob Project")

	// User A creates a target.
	createA := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Target One",
		"web_url": "https://app.example.test",
		"authorization_status": "declared_authorized"
	}`, cookieA, origin)
	if createA.Code != http.StatusCreated {
		t.Fatalf("createA status = %d", createA.Code)
	}
	var targetA handlers.ProjectTargetDTO
	if err := json.Unmarshal(createA.Body.Bytes(), &targetA); err != nil {
		t.Fatalf("decode targetA: %v", err)
	}

	// Duplicate name or URL inside projA -> 409 CONFLICT.
	dupName := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type": "web_url",
		"name": "target one",
		"web_url": "https://other.example.test",
		"authorization_status": "declared_authorized"
	}`, cookieA, origin)
	if dupName.Code != http.StatusConflict {
		t.Fatalf("duplicate name status = %d, want 409", dupName.Code)
	}
	dupURL := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Different Name",
		"web_url": "https://app.example.test",
		"authorization_status": "declared_authorized"
	}`, cookieA, origin)
	if dupURL.Code != http.StatusConflict {
		t.Fatalf("duplicate URL status = %d, want 409", dupURL.Code)
	}

	// Same URL in Bob's own project IS allowed.
	createB := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projB.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Target One",
		"web_url": "https://app.example.test",
		"authorization_status": "declared_authorized"
	}`, cookieB, origin)
	if createB.Code != http.StatusCreated {
		t.Fatalf("Bob create same URL in own project status = %d, want 201", createB.Code)
	}

	// Cross-user IDOR: Bob blocked 403 across all target routes, invalid UUID 400, missing 404.
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA.ID+"/targets", "", cookieB, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR list targets status = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{"target_type":"web_url","name":"X","web_url":"https://x.test","authorization_status":"declared_authorized"}`, cookieB, origin); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR create target status = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+targetA.ID, `{"name":"Pwned"}`, cookieB, origin); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR patch target status = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/targets/"+targetA.ID+"/validate", "", cookieB, origin); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR validate target status = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/targets/"+targetA.ID, "", cookieB, origin); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR delete target status = %d, want 403", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/bad-uuid/targets", "", cookieA, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid projectId status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/bad-uuid", `{"name":"X"}`, cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid targetId status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/targets/00000000-0000-4000-8000-000000000999", "", cookieA, origin); rec.Code != http.StatusNotFound {
		t.Fatalf("nonexistent targetId status = %d, want 404", rec.Code)
	}

	// Audit transaction rollback leaves zero orphan rows or scopes.
	injectedErr := errors.New("audit insert failed")
	brokenSvc, err := target.NewService(h.db, h.targetRepo, failingAuditRecorder{err: injectedErr}, h.vault, h.targetPolicy)
	if err != nil {
		t.Fatalf("NewService broken: %v", err)
	}
	rbURL := "https://rollback.example.test"
	if _, err := brokenSvc.Create(ctx, target.ActorContext{UserID: userA.ID}, projA.ID, target.CreateInput{
		TargetType:          target.TypeWebURL,
		Name:                "Rollback Target",
		WebURL:              &rbURL,
		AuthorizationStatus: target.AuthStatusDeclaredAuthorized,
	}); !errors.Is(err, injectedErr) {
		t.Fatalf("expected injected audit error, got %v", err)
	}
	var rbCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM project_targets WHERE project_id = $1::uuid AND name = 'Rollback Target'`, projA.ID).Scan(&rbCount); err != nil {
		t.Fatalf("verify rollback count: %v", err)
	}
	if rbCount != 0 {
		t.Fatalf("expected 0 rows after audit rollback, got %d", rbCount)
	}

	// Concurrent target creation with identical payload -> strictly 1x 201 and 9x 409.
	const contenders = 10
	start := make(chan struct{})
	codes := make(chan int, contenders)
	var wg sync.WaitGroup
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
				"target_type": "web_url",
				"name": "Concurrent Target",
				"web_url": "https://concurrent.example.test",
				"authorization_status": "declared_authorized"
			}`, cookieA, origin)
			codes <- rec.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	var okCount, conflictCount int
	for c := range codes {
		switch c {
		case http.StatusCreated:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent create code %d", c)
		}
	}
	if okCount != 1 || conflictCount != contenders-1 {
		t.Fatalf("expected 1x 201 and %dx 409, got %dx 201 and %dx 409", contenders-1, okCount, conflictCount)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit chain verification failed after concurrent target test: %v", err)
	}
}
