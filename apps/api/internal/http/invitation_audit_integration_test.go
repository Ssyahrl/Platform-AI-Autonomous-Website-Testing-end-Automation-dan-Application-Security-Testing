package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func loginCookies(t *testing.T, h *authTestHarness, email, password, remoteIP string) []*http.Cookie {
	t.Helper()

	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.RemoteAddr = remoteIP + ":41000"
	req.Header.Set("Origin", "http://127.0.0.1:5173")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login for %s failed: %d (%s)", email, rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if findCookie(cookies, httpx.AccessTokenCookieName) == nil {
		t.Fatalf("missing access cookie on login for %s", email)
	}
	return cookies
}

func TestInvitationLifecycleNoPublicRegisterAndAuditChain(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	// 1. Public registration must never exist (ADR-012): POST /api/v1/auth/register -> 404.
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register",
		strings.NewReader(`{"email":"rogue@sentriq.local","full_name":"Rogue User","password":"RoguePassword123!"}`))
	regReq.Header.Set("Origin", "http://127.0.0.1:5173")
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	h.router.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for disabled public /auth/register, got %d (%s)", regRec.Code, regRec.Body.String())
	}

	// 2. Seed initial QA Engineer and verify unauthenticated POST /auth/invitations returns 401.
	inviterCred := randomAuthCredential(t, "inviter")
	inviter, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "inviter@sentriq.local",
		FullName: "Raka Wijaya",
		Password: inviterCred,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	unauthInviteReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"unauth@sentriq.local","full_name":"Unauth User"}`))
	unauthInviteReq.Header.Set("Origin", "http://127.0.0.1:5173")
	unauthInviteRec := httptest.NewRecorder()
	h.router.ServeHTTP(unauthInviteRec, unauthInviteReq)
	if unauthInviteRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated POST /auth/invitations, got %d", unauthInviteRec.Code)
	}

	inviterCookies := loginCookies(t, h, inviter.Email, inviterCred, "127.0.0.1")

	// 3. Create invitation for a new QA Engineer.
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"  Invited.QA@Sentriq.Local ","full_name":"Siti Rahmawati"}`))
	createReq.RemoteAddr = "127.0.0.1:42000"
	createReq.Header.Set("Origin", "http://127.0.0.1:5173")
	createReq.Header.Set("Content-Type", "application/json")
	for _, c := range inviterCookies {
		createReq.AddCookie(c)
	}
	createRec := httptest.NewRecorder()
	h.router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for CreateInvitation, got %d (%s)", createRec.Code, createRec.Body.String())
	}

	var invResp handlers.CreateInvitationResponseDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &invResp); err != nil {
		t.Fatalf("unmarshal CreateInvitationResponse: %v", err)
	}
	if invResp.UserID == "" || invResp.Email != "invited.qa@sentriq.local" || !strings.HasPrefix(invResp.InvitationToken, "inv_") {
		t.Fatalf("unexpected CreateInvitationResponse: %+v", invResp)
	}
	expiresAt, err := time.Parse(time.RFC3339, invResp.ExpiresAt)
	if err != nil {
		t.Fatalf("parse expires_at %q: %v", invResp.ExpiresAt, err)
	}
	expectedExpiry := h.now().Add(auth.InvitationTTL)
	if !expiresAt.Equal(expectedExpiry) {
		t.Fatalf("expected expires_at=%s, got %s", expectedExpiry, expiresAt)
	}

	// Confirm DB stores SHA-256 hash only (not plaintext token) and invited user cannot log in yet.
	var storedHash, storedStatus, storedInvitedBy string
	var storedActive bool
	err = h.db.QueryRowContext(ctx,
		`SELECT invitation_token_hash, account_status, is_active, invited_by::text FROM users WHERE id = $1`,
		invResp.UserID,
	).Scan(&storedHash, &storedStatus, &storedActive, &storedInvitedBy)
	if err != nil {
		t.Fatalf("query invited user: %v", err)
	}
	if storedHash != auth.HashOpaqueToken(invResp.InvitationToken) || storedHash == invResp.InvitationToken {
		t.Fatalf("expected SHA-256 hashed invitation token in DB, got %q", storedHash)
	}
	if storedStatus != user.StatusInvited || storedActive || storedInvitedBy != inviter.ID {
		t.Fatalf("unexpected invited user DB state: status=%q active=%v invited_by=%q", storedStatus, storedActive, storedInvitedBy)
	}

	invitedLoginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"email":"invited.qa@sentriq.local","password":"SomePassword123!"}`))
	invitedLoginReq.RemoteAddr = "127.0.0.1:42001"
	invitedLoginReq.Header.Set("Origin", "http://127.0.0.1:5173")
	invitedLoginRec := httptest.NewRecorder()
	h.router.ServeHTTP(invitedLoginRec, invitedLoginReq)
	if invitedLoginRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when logging in before invitation activation, got %d", invitedLoginRec.Code)
	}

	// 4. Duplicate pending invitation for the same email returns 409 CONFLICT.
	dupPendingReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"invited.qa@sentriq.local","full_name":"Siti Rahmawati"}`))
	dupPendingReq.Header.Set("Origin", "http://127.0.0.1:5173")
	for _, c := range inviterCookies {
		dupPendingReq.AddCookie(c)
	}
	dupPendingRec := httptest.NewRecorder()
	h.router.ServeHTTP(dupPendingRec, dupPendingReq)
	if dupPendingRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for active pending invitation, got %d (%s)", dupPendingRec.Code, dupPendingRec.Body.String())
	}

	// 5. Accept invitation activates account as qa_engineer and consumes token single-use.
	invitedCred := randomAuthCredential(t, "invited-pass")
	acceptBody := fmt.Sprintf(`{"token":%q,"password":%q}`, invResp.InvitationToken, invitedCred)
	acceptReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation", strings.NewReader(acceptBody))
	acceptReq.RemoteAddr = "127.0.0.1:42002"
	acceptReq.Header.Set("Origin", "http://127.0.0.1:5173")
	acceptRec := httptest.NewRecorder()
	h.router.ServeHTTP(acceptRec, acceptReq)
	if acceptRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on AcceptInvitation, got %d (%s)", acceptRec.Code, acceptRec.Body.String())
	}

	var profile handlers.UserProfileDTO
	if err := json.Unmarshal(acceptRec.Body.Bytes(), &profile); err != nil {
		t.Fatalf("unmarshal UserProfile: %v", err)
	}
	if profile.ID != invResp.UserID || profile.Role != user.RoleQAEngineer || profile.AccountStatus != user.StatusActive {
		t.Fatalf("unexpected activated UserProfile: %+v", profile)
	}

	// 6. Reusing the same invitation token fails cleanly (401 since token_hash is cleared).
	reuseReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation", strings.NewReader(acceptBody))
	reuseReq.RemoteAddr = "127.0.0.1:42003"
	reuseReq.Header.Set("Origin", "http://127.0.0.1:5173")
	reuseRec := httptest.NewRecorder()
	h.router.ServeHTTP(reuseRec, reuseReq)
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when reusing consumed invitation token, got %d (%s)", reuseRec.Code, reuseRec.Body.String())
	}

	// 7. Duplicate invitation for already active user returns 409 CONFLICT.
	dupActiveReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"invited.qa@sentriq.local","full_name":"Siti Rahmawati"}`))
	dupActiveReq.Header.Set("Origin", "http://127.0.0.1:5173")
	for _, c := range inviterCookies {
		dupActiveReq.AddCookie(c)
	}
	dupActiveRec := httptest.NewRecorder()
	h.router.ServeHTTP(dupActiveRec, dupActiveReq)
	if dupActiveRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for already active email, got %d (%s)", dupActiveRec.Code, dupActiveRec.Body.String())
	}

	// 8. Activated user can log in and hit GET /auth/me.
	invitedCookies := loginCookies(t, h, "invited.qa@sentriq.local", invitedCred, "127.0.0.1")
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, c := range invitedCookies {
		meReq.AddCookie(c)
	}
	meRec := httptest.NewRecorder()
	h.router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/me for activated invitee, got %d", meRec.Code)
	}

	// 9. Verify audit_logs hash chain integrity and zero plaintext secret/token leakage in logs/audit metadata.
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit_logs hash chain corrupted: %v", err)
	}
	logsText := h.logBuf.String()
	for _, secret := range []string{invResp.InvitationToken, invitedCred, inviterCred} {
		if strings.Contains(logsText, secret) {
			t.Fatalf("secret/token leaked in application logs")
		}
	}
	var leakedMetaCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_logs WHERE metadata::text LIKE $1`,
		"%"+invResp.InvitationToken+"%",
	).Scan(&leakedMetaCount); err != nil {
		t.Fatalf("query audit_logs metadata: %v", err)
	}
	if leakedMetaCount != 0 {
		t.Fatalf("plaintext invitation token leaked into audit_logs metadata")
	}
}

func TestInvitationExpiryReissueAndConcurrencyRace(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	inviterCred := randomAuthCredential(t, "exp-inv")
	inviter, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "exp-inviter@sentriq.local",
		FullName: "Inviter Expiry",
		Password: inviterCred,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}
	inviterCookies := loginCookies(t, h, inviter.Email, inviterCred, "127.0.0.1")

	// Create invitation, then advance clock past 24h TTL -> accept must fail with 401.
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"expiry@sentriq.local","full_name":"Expiry QA"}`))
	createReq.Header.Set("Origin", "http://127.0.0.1:5173")
	for _, c := range inviterCookies {
		createReq.AddCookie(c)
	}
	createRec := httptest.NewRecorder()
	h.router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", createRec.Code)
	}
	var firstInv handlers.CreateInvitationResponseDTO
	_ = json.Unmarshal(createRec.Body.Bytes(), &firstInv)

	h.advanceTime(24*time.Hour + time.Minute)
	newPass := randomAuthCredential(t, "expiry-pass")
	expiredAcceptReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation",
		strings.NewReader(fmt.Sprintf(`{"token":%q,"password":%q}`, firstInv.InvitationToken, newPass)))
	expiredAcceptReq.RemoteAddr = "127.0.0.1:43001"
	expiredAcceptReq.Header.Set("Origin", "http://127.0.0.1:5173")
	expiredAcceptRec := httptest.NewRecorder()
	h.router.ServeHTTP(expiredAcceptRec, expiredAcceptReq)
	if expiredAcceptRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for >24h expired invitation, got %d (%s)", expiredAcceptRec.Code, expiredAcceptRec.Body.String())
	}

	// Re-login because advancing clock 24h expired the 15-minute access JWT.
	inviterCookies = loginCookies(t, h, inviter.Email, inviterCred, "127.0.0.1")

	// Reissue expired invitation for the same email -> succeeds with fresh token & invalidates old token.
	reissueReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"expiry@sentriq.local","full_name":"Expiry QA Reissued"}`))
	reissueReq.Header.Set("Origin", "http://127.0.0.1:5173")
	for _, c := range inviterCookies {
		reissueReq.AddCookie(c)
	}
	reissueRec := httptest.NewRecorder()
	h.router.ServeHTTP(reissueRec, reissueReq)
	if reissueRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on reissue after expiry, got %d (%s)", reissueRec.Code, reissueRec.Body.String())
	}
	var secondInv handlers.CreateInvitationResponseDTO
	_ = json.Unmarshal(reissueRec.Body.Bytes(), &secondInv)
	if secondInv.UserID != firstInv.UserID || secondInv.InvitationToken == firstInv.InvitationToken {
		t.Fatalf("expected same user_id and rotated token on reissue: first=%+v second=%+v", firstInv, secondInv)
	}

	// Concurrent accept-invitation race (10 goroutines): strictly 1 succeeds (200), 9 fail cleanly.
	const contenders = 10
	startBarrier := make(chan struct{})
	codes := make(chan int, contenders)
	var wg sync.WaitGroup
	wg.Add(contenders)
	for i := 0; i < contenders; i++ {
		idx := i
		go func() {
			defer wg.Done()
			<-startBarrier
			payload := fmt.Sprintf(`{"token":%q,"password":%q}`, secondInv.InvitationToken, newPass)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation", strings.NewReader(payload))
			req.RemoteAddr = fmt.Sprintf("10.0.0.%d:44000", idx+10) // distinct IPs so rate limiter does not interfere
			req.Header.Set("Origin", "http://127.0.0.1:5173")
			rec := httptest.NewRecorder()
			h.router.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}

	close(startBarrier)
	wg.Wait()
	close(codes)

	var okCount, rejectCount int
	for c := range codes {
		switch c {
		case http.StatusOK:
			okCount++
		case http.StatusUnauthorized, http.StatusConflict:
			rejectCount++
		default:
			t.Fatalf("unexpected HTTP status %d during concurrent accept-invitation race", c)
		}
	}
	if okCount != 1 || rejectCount != contenders-1 {
		t.Fatalf("single-use invitation race failed: expected 1x 200 and %dx rejected, got %dx 200 and %dx rejected",
			contenders-1, okCount, rejectCount)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit_logs hash chain corrupted after concurrent accept race: %v", err)
	}
}

func TestInvitationSecurityCSRFValidationRateLimitAndAuditLogsIsolation(t *testing.T) {
	h := setupAuthHarness(t, true)
	ctx := context.Background()

	// Seed two independent QA Engineers (User A and User B).
	passA := randomAuthCredential(t, "sec-a")
	userA, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "usera@sentriq.local",
		FullName: "QA Engineer A",
		Password: passA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser A: %v", err)
	}
	passB := randomAuthCredential(t, "sec-b")
	userB, err := h.provSvc.ProvisionUser(ctx, user.ProvisionInput{
		Email:    "userb@sentriq.local",
		FullName: "QA Engineer B",
		Password: passB,
	})
	if err != nil {
		t.Fatalf("ProvisionUser B: %v", err)
	}

	loginWithOrigin := func(email, password string) []*http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)))
		req.RemoteAddr = "127.0.0.1:45000"
		req.Header.Set("Origin", "https://sentriq.example.com")
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d (%s)", email, rec.Code, rec.Body.String())
		}
		return rec.Result().Cookies()
	}

	cookiesA := loginWithOrigin(userA.Email, passA)
	cookiesB := loginWithOrigin(userB.Email, passB)

	// 1. CSRF defense rejects cross-origin POST /auth/invitations and POST /auth/accept-invitation.
	csrfInvReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"csrf@sentriq.local","full_name":"CSRF Test"}`))
	csrfInvReq.Header.Set("Origin", "https://evil.attacker.example")
	for _, c := range cookiesA {
		csrfInvReq.AddCookie(c)
	}
	csrfInvRec := httptest.NewRecorder()
	h.router.ServeHTTP(csrfInvRec, csrfInvReq)
	if csrfInvRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF on /auth/invitations, got %d", csrfInvRec.Code)
	}

	csrfAcceptReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation",
		strings.NewReader(`{"token":"inv_some_token_1234567890","password":"StrongPassword123!"}`))
	csrfAcceptReq.Header.Set("Origin", "https://evil.attacker.example")
	csrfAcceptRec := httptest.NewRecorder()
	h.router.ServeHTTP(csrfAcceptRec, csrfAcceptReq)
	if csrfAcceptRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF on /auth/accept-invitation, got %d", csrfAcceptRec.Code)
	}

	// 2. Strict JSON decoding rejects unknown fields and oversized >1 MiB bodies on invitation endpoints.
	unknownFieldReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"x@sentriq.local","full_name":"Test User","role":"admin"}`))
	unknownFieldReq.Header.Set("Origin", "https://sentriq.example.com")
	for _, c := range cookiesA {
		unknownFieldReq.AddCookie(c)
	}
	unknownFieldRec := httptest.NewRecorder()
	h.router.ServeHTTP(unknownFieldRec, unknownFieldReq)
	if unknownFieldRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d", unknownFieldRec.Code)
	}

	oversized := `{"token":"inv_some_token_1234567890","password":"` + strings.Repeat("A", (1<<20)+64) + `"}`
	oversizedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation", strings.NewReader(oversized))
	oversizedReq.Header.Set("Origin", "https://sentriq.example.com")
	oversizedRec := httptest.NewRecorder()
	h.router.ServeHTTP(oversizedRec, oversizedReq)
	if oversizedRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1 MiB body, got %d", oversizedRec.Code)
	}

	// 3. Rate limiting on POST /api/v1/auth/accept-invitation after 5 failed token guesses.
	for i := 0; i < 5; i++ {
		badTokReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation",
			strings.NewReader(`{"token":"inv_wrong_token_0000000001","password":"StrongPassword123!"}`))
		badTokReq.RemoteAddr = "198.51.100.77:51000"
		badTokReq.Header.Set("Origin", "https://sentriq.example.com")
		badTokRec := httptest.NewRecorder()
		h.router.ServeHTTP(badTokRec, badTokReq)
		if badTokRec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, badTokRec.Code)
		}
	}
	rateLimitedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/accept-invitation",
		strings.NewReader(`{"token":"inv_wrong_token_0000000001","password":"StrongPassword123!"}`))
	rateLimitedReq.RemoteAddr = "198.51.100.77:51000"
	rateLimitedReq.Header.Set("Origin", "https://sentriq.example.com")
	rateLimitedRec := httptest.NewRecorder()
	h.router.ServeHTTP(rateLimitedRec, rateLimitedReq)
	if rateLimitedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failed accept-invitation attempts, got %d", rateLimitedRec.Code)
	}
	if rateLimitedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// 4. User A creates an invitation -> produces user.invited audit event under User A's actor_id.
	invAReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations",
		strings.NewReader(`{"email":"scoped-invitee@sentriq.local","full_name":"Scoped Invitee"}`))
	invAReq.Header.Set("Origin", "https://sentriq.example.com")
	for _, c := range cookiesA {
		invAReq.AddCookie(c)
	}
	invARec := httptest.NewRecorder()
	h.router.ServeHTTP(invARec, invAReq)
	if invARec.Code != http.StatusCreated {
		t.Fatalf("User A CreateInvitation failed: %d (%s)", invARec.Code, invARec.Body.String())
	}

	// 5. GET /api/v1/audit-logs without authentication returns 401.
	unauthAuditReq := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs", nil)
	unauthAuditRec := httptest.NewRecorder()
	h.router.ServeHTTP(unauthAuditRec, unauthAuditReq)
	if unauthAuditRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated GET /audit-logs, got %d", unauthAuditRec.Code)
	}

	// 6. Query parameter validation on GET /api/v1/audit-logs.
	badQueries := []string{
		"/api/v1/audit-logs?page=0",
		"/api/v1/audit-logs?limit=101",
		"/api/v1/audit-logs?project_id=not-a-uuid",
		"/api/v1/audit-logs?from=not-rfc3339",
		"/api/v1/audit-logs?from=2026-12-10T00:00:00Z&to=2026-12-09T00:00:00Z",
	}
	for _, qURL := range badQueries {
		badReq := httptest.NewRequest(http.MethodGet, qURL, nil)
		for _, c := range cookiesA {
			badReq.AddCookie(c)
		}
		badRec := httptest.NewRecorder()
		h.router.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", qURL, badRec.Code, badRec.Body.String())
		}
	}

	// 7. Strict ownership isolation: User B querying GET /api/v1/audit-logs (even if forging ?actor_id=userA.ID)
	// must NEVER see any record belonging to User A (or unauthenticated/other actors).
	bAuditReq := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?actor_id="+userA.ID, nil)
	for _, c := range cookiesB {
		bAuditReq.AddCookie(c)
	}
	bAuditRec := httptest.NewRecorder()
	h.router.ServeHTTP(bAuditRec, bAuditReq)
	if bAuditRec.Code != http.StatusOK {
		t.Fatalf("User B GET /audit-logs failed: %d (%s)", bAuditRec.Code, bAuditRec.Body.String())
	}
	var bLogs auditlog.ListResult
	if err := json.Unmarshal(bAuditRec.Body.Bytes(), &bLogs); err != nil {
		t.Fatalf("unmarshal User B PaginatedAuditLogs: %v", err)
	}
	for _, item := range bLogs.Items {
		if item.ActorID == nil || *item.ActorID != userB.ID {
			t.Fatalf("cross-account audit log leak detected for User B: entry %+v", item)
		}
		if item.EventType == "user.invited" {
			t.Fatalf("User B observed User A's user.invited audit event")
		}
	}

	// 8. User A filtering by event_type=user.invited receives only User A's user.invited entry with pagination meta.
	aAuditReq := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?event_type=user.invited&page=1&limit=10", nil)
	for _, c := range cookiesA {
		aAuditReq.AddCookie(c)
	}
	aAuditRec := httptest.NewRecorder()
	h.router.ServeHTTP(aAuditRec, aAuditReq)
	if aAuditRec.Code != http.StatusOK {
		t.Fatalf("User A GET /audit-logs failed: %d (%s)", aAuditRec.Code, aAuditRec.Body.String())
	}
	var aLogs auditlog.ListResult
	if err := json.Unmarshal(aAuditRec.Body.Bytes(), &aLogs); err != nil {
		t.Fatalf("unmarshal User A PaginatedAuditLogs: %v", err)
	}
	if len(aLogs.Items) != 1 || aLogs.Pagination.TotalItems != 1 || aLogs.Pagination.TotalPages != 1 {
		t.Fatalf("unexpected User A audit log pagination/items: %+v", aLogs)
	}
	if aLogs.Items[0].ActorID == nil || *aLogs.Items[0].ActorID != userA.ID || aLogs.Items[0].EventType != "user.invited" {
		t.Fatalf("unexpected audit entry returned for User A: %+v", aLogs.Items[0])
	}
}
