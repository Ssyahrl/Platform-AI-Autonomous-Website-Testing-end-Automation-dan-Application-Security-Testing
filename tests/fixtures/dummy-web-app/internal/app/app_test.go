package app_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/tests/fixtures/dummy-web-app/internal/app"
)

type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func newStepClock() *stepClock {
	return &stepClock{now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestClient(t *testing.T, handler http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	cli := &http.Client{
		Jar: jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return srv, cli
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

func mustPostForm(t *testing.T, cli *http.Client, targetURL string, vals url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := cli.PostForm(targetURL, vals)
	if err != nil {
		t.Fatalf("POST %s: %v", targetURL, err)
	}
	body := readBody(t, resp)
	return resp, body
}

func loginAsSeedUser(t *testing.T, cli *http.Client, baseURL string) {
	t.Helper()
	resp, body := mustPostForm(t, cli, baseURL+"/login", url.Values{
		"identifier": {"qa_demo"},
		"password":   {"SentriqDemo#2026"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/dashboard" {
		t.Fatalf("login redirect = (%d, %q), body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
}

func TestHomeAndNavigationSelfContainedSelectors(t *testing.T) {
	t.Parallel()
	a := app.New(app.Config{})
	srv, cli := newTestClient(t, a.Handler())

	resp, err := cli.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		`data-testid="home-page"`,
		`data-testid="main-nav"`,
		`data-testid="nav-register"`,
		`data-testid="nav-login"`,
		`data-testid="nav-dashboard"`,
		`data-testid="nav-feedback"`,
		`data-testid="nav-profile"`,
		`data-testid="nav-checkout"`,
		`data-testid="nav-captcha"`,
		`data-testid="nav-security-lab"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("home page missing selector %s", want)
		}
	}
	if strings.Contains(body, "https://cdn") || strings.Contains(body, "http://cdn") {
		t.Fatal("home page must not reference external CDNs")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected standard security headers on /, got %+v", resp.Header)
	}
}

func TestRegistrationValidationDuplicateAndRedirect(t *testing.T) {
	t.Parallel()
	a := app.New(app.Config{})
	srv, cli := newTestClient(t, a.Handler())

	cases := []struct {
		name     string
		vals     url.Values
		wantCode int
		wantText string
	}{
		{
			name:     "missing required fields",
			vals:     url.Values{"username": {""}, "email": {""}, "password": {""}, "confirm_password": {""}},
			wantCode: http.StatusBadRequest,
			wantText: "All registration fields are required",
		},
		{
			name:     "invalid email",
			vals:     url.Values{"username": {"alice99"}, "email": {"not-an-email"}, "password": {"Secret123!"}, "confirm_password": {"Secret123!"}},
			wantCode: http.StatusBadRequest,
			wantText: "Invalid email address format",
		},
		{
			name:     "password mismatch",
			vals:     url.Values{"username": {"alice99"}, "email": {"alice@dummy.lab"}, "password": {"Secret123!"}, "confirm_password": {"Mismatch123!"}},
			wantCode: http.StatusBadRequest,
			wantText: "Password and confirmation do not match",
		},
		{
			name:     "duplicate seed username",
			vals:     url.Values{"username": {"qa_demo"}, "email": {"new@dummy.lab"}, "password": {"Secret123!"}, "confirm_password": {"Secret123!"}},
			wantCode: http.StatusConflict,
			wantText: "already registered",
		},
		{
			name:     "duplicate seed email",
			vals:     url.Values{"username": {"fresh_user"}, "email": {"QA_DEMO@dummy.lab"}, "password": {"Secret123!"}, "confirm_password": {"Secret123!"}},
			wantCode: http.StatusConflict,
			wantText: "already registered",
		},
	}

	for _, tc := range cases {
		resp, body := mustPostForm(t, cli, srv.URL+"/register", tc.vals)
		if resp.StatusCode != tc.wantCode {
			t.Fatalf("%s status = %d, want %d", tc.name, resp.StatusCode, tc.wantCode)
		}
		if !strings.Contains(body, `data-testid="register-error"`) || !strings.Contains(body, tc.wantText) {
			t.Fatalf("%s body missing expected error %q", tc.name, tc.wantText)
		}
	}

	// Successful synthetic registration redirects deterministically to /login?registered=1 and never leaks password.
	secretPass := "FreshSecret#9911"
	resp, body := mustPostForm(t, cli, srv.URL+"/register", url.Values{
		"username":         {"alice_e2e"},
		"email":            {"alice_e2e@dummy.lab"},
		"password":         {secretPass},
		"confirm_password": {secretPass},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login?registered=1" {
		t.Fatalf("valid registration redirect = (%d, %q), body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// Log in with newly registered user.
	loginResp, loginBody := mustPostForm(t, cli, srv.URL+"/login", url.Values{
		"identifier": {"alice_e2e@dummy.lab"},
		"password":   {secretPass},
	})
	if loginResp.StatusCode != http.StatusSeeOther || loginResp.Header.Get("Location") != "/dashboard" {
		t.Fatalf("login with new user failed: (%d, %q) %s", loginResp.StatusCode, loginResp.Header.Get("Location"), loginBody)
	}
}

func TestAuthenticationSessionExpiryProtectedDashboardAndSecretSafety(t *testing.T) {
	t.Parallel()
	clk := newStepClock()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a := app.New(app.Config{
		Logger:     logger,
		SessionTTL: 10 * time.Minute,
		Clock:      clk.Now,
	})
	srv, cli := newTestClient(t, a.Handler())

	// Protected dashboard without session redirects to login.
	dashUnauth, err := cli.Get(srv.URL + "/dashboard")
	if err != nil {
		t.Fatalf("GET /dashboard unauth: %v", err)
	}
	_ = readBody(t, dashUnauth)
	if dashUnauth.StatusCode != http.StatusSeeOther || dashUnauth.Header.Get("Location") != "/login?expired=1" {
		t.Fatalf("unauth dashboard redirect = (%d, %q)", dashUnauth.StatusCode, dashUnauth.Header.Get("Location"))
	}

	// Unknown user and invalid password return 401 generic error.
	badUserResp, badUserBody := mustPostForm(t, cli, srv.URL+"/login", url.Values{
		"identifier": {"nobody_exists"},
		"password":   {"WrongSecret#999"},
	})
	if badUserResp.StatusCode != http.StatusUnauthorized || !strings.Contains(badUserBody, "Invalid credentials") {
		t.Fatalf("unknown user response = (%d, %s)", badUserResp.StatusCode, badUserBody)
	}

	badPassResp, badPassBody := mustPostForm(t, cli, srv.URL+"/login", url.Values{
		"identifier": {"qa_demo"},
		"password":   {"BadPassAttempt#999"},
	})
	if badPassResp.StatusCode != http.StatusUnauthorized || !strings.Contains(badPassBody, "Invalid credentials") {
		t.Fatalf("bad pass response = (%d, %s)", badPassResp.StatusCode, badPassBody)
	}

	// Valid login issues HttpOnly cookie and unlocks /dashboard.
	loginAsSeedUser(t, cli, srv.URL)
	uParsed, _ := url.Parse(srv.URL)
	var hasSessionCookie bool
	for _, c := range cli.Jar.Cookies(uParsed) {
		if c.Name == app.SessionCookieName && c.Value != "" {
			hasSessionCookie = true
		}
	}
	if !hasSessionCookie {
		t.Fatal("expected session cookie stored after login")
	}

	dashOK, err := cli.Get(srv.URL + "/dashboard")
	if err != nil {
		t.Fatalf("GET /dashboard auth: %v", err)
	}
	dashBody := readBody(t, dashOK)
	if dashOK.StatusCode != http.StatusOK || !strings.Contains(dashBody, `data-testid="dashboard"`) || !strings.Contains(dashBody, "qa_demo") {
		t.Fatalf("authenticated dashboard failed: (%d, %s)", dashOK.StatusCode, dashBody)
	}

	// Verify GET /login password input always uses type="password" and never exposes passwords in HTML or logs.
	loginPage, _ := cli.Get(srv.URL + "/login")
	loginHTML := readBody(t, loginPage)
	if !strings.Contains(loginHTML, `type="password"`) {
		t.Fatal("/login missing type=password attribute")
	}
	for _, secret := range []string{"SentriqDemo#2026", "BadPassAttempt#999", "WrongSecret#999"} {
		if strings.Contains(dashBody, secret) || strings.Contains(loginHTML, secret) || strings.Contains(logBuf.String(), secret) {
			t.Fatalf("secret %q exposed in HTML or logs", secret)
		}
	}

	// Session expiration invalidates /dashboard access.
	clk.Advance(11 * time.Minute)
	dashExp, err := cli.Get(srv.URL + "/dashboard")
	if err != nil {
		t.Fatalf("GET /dashboard expired: %v", err)
	}
	_ = readBody(t, dashExp)
	if dashExp.StatusCode != http.StatusSeeOther || dashExp.Header.Get("Location") != "/login?expired=1" {
		t.Fatalf("expired session dashboard redirect = (%d, %q)", dashExp.StatusCode, dashExp.Header.Get("Location"))
	}

	// Re-login then explicit logout invalidates session.
	loginAsSeedUser(t, cli, srv.URL)
	logoutResp, _ := mustPostForm(t, cli, srv.URL+"/logout", url.Values{})
	if logoutResp.StatusCode != http.StatusSeeOther || logoutResp.Header.Get("Location") != "/login?logged_out=1" {
		t.Fatalf("logout redirect = (%d, %q)", logoutResp.StatusCode, logoutResp.Header.Get("Location"))
	}
	dashAfterLogout, _ := cli.Get(srv.URL + "/dashboard")
	_ = readBody(t, dashAfterLogout)
	if dashAfterLogout.StatusCode != http.StatusSeeOther {
		t.Fatalf("dashboard after logout = %d, want redirect", dashAfterLogout.StatusCode)
	}
}

func TestFormValidationPositiveNegativeAndBoundaryFeedbackAndProfile(t *testing.T) {
	t.Parallel()
	a := app.New(app.Config{})
	srv, cli := newTestClient(t, a.Handler())

	// Feedback boundary & invalid checks (server-side enforced).
	fbCases := []struct {
		name     string
		vals     url.Values
		wantCode int
		wantAttr string
	}{
		{
			name:     "name too short (1 char)",
			vals:     url.Values{"name": {"A"}, "email": {"a@b.co"}, "rating": {"3"}, "message": {"Valid feedback text here."}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="feedback-error"`,
		},
		{
			name:     "rating below boundary (0)",
			vals:     url.Values{"name": {"Alice"}, "email": {"a@b.co"}, "rating": {"0"}, "message": {"Valid feedback text here."}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="feedback-error"`,
		},
		{
			name:     "rating above boundary (6)",
			vals:     url.Values{"name": {"Alice"}, "email": {"a@b.co"}, "rating": {"6"}, "message": {"Valid feedback text here."}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="feedback-error"`,
		},
		{
			name:     "message too short (9 chars)",
			vals:     url.Values{"name": {"Alice"}, "email": {"a@b.co"}, "rating": {"5"}, "message": {"123456789"}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="feedback-error"`,
		},
		{
			name:     "invalid email",
			vals:     url.Values{"name": {"Alice"}, "email": {"bad-email"}, "rating": {"4"}, "message": {"Valid feedback text here."}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="feedback-error"`,
		},
		{
			name:     "exact lower boundary valid (2 chars name, rating 1, 10 chars message)",
			vals:     url.Values{"name": {"Al"}, "email": {"al@dummy.lab"}, "rating": {"1"}, "message": {"1234567890"}},
			wantCode: http.StatusOK,
			wantAttr: `data-testid="feedback-success"`,
		},
		{
			name:     "exact upper boundary valid (60 chars name, rating 5, 500 chars message)",
			vals:     url.Values{"name": {strings.Repeat("N", 60)}, "email": {"max@dummy.lab"}, "rating": {"5"}, "message": {strings.Repeat("M", 500)}},
			wantCode: http.StatusOK,
			wantAttr: `data-testid="feedback-success"`,
		},
	}
	for _, tc := range fbCases {
		resp, body := mustPostForm(t, cli, srv.URL+"/feedback", tc.vals)
		if resp.StatusCode != tc.wantCode || !strings.Contains(body, tc.wantAttr) {
			t.Fatalf("feedback %s got (%d, has %s=%v)", tc.name, resp.StatusCode, tc.wantAttr, strings.Contains(body, tc.wantAttr))
		}
	}

	// Profile boundary tests require login.
	loginAsSeedUser(t, cli, srv.URL)
	profCases := []struct {
		name     string
		vals     url.Values
		wantCode int
		wantAttr string
	}{
		{
			name:     "age below minimum (17)",
			vals:     url.Values{"display_name": {"QA User"}, "age": {"17"}, "website": {"https://example.com"}, "bio": {"hello"}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="profile-error"`,
		},
		{
			name:     "age above maximum (121)",
			vals:     url.Values{"display_name": {"QA User"}, "age": {"121"}, "website": {"https://example.com"}, "bio": {"hello"}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="profile-error"`,
		},
		{
			name:     "invalid website scheme",
			vals:     url.Values{"display_name": {"QA User"}, "age": {"25"}, "website": {"javascript:alert(1)"}, "bio": {"hello"}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="profile-error"`,
		},
		{
			name:     "bio over max (251 chars)",
			vals:     url.Values{"display_name": {"QA User"}, "age": {"25"}, "website": {""}, "bio": {strings.Repeat("B", 251)}},
			wantCode: http.StatusBadRequest,
			wantAttr: `data-testid="profile-error"`,
		},
		{
			name:     "valid profile at age boundary (18)",
			vals:     url.Values{"display_name": {"QA Verified"}, "age": {"18"}, "website": {"https://dummy-shop.lab/about"}, "bio": {strings.Repeat("B", 250)}},
			wantCode: http.StatusOK,
			wantAttr: `data-testid="profile-success"`,
		},
	}
	for _, tc := range profCases {
		resp, body := mustPostForm(t, cli, srv.URL+"/profile", tc.vals)
		if resp.StatusCode != tc.wantCode || !strings.Contains(body, tc.wantAttr) {
			t.Fatalf("profile %s got (%d, has %s=%v)", tc.name, resp.StatusCode, tc.wantAttr, strings.Contains(body, tc.wantAttr))
		}
	}
}

func TestCheckoutFlowAndRejections(t *testing.T) {
	t.Parallel()
	a := app.New(app.Config{})
	srv, cli := newTestClient(t, a.Handler())
	loginAsSeedUser(t, cli, srv.URL)

	// Invalid product and quantity boundaries rejected.
	badProdResp, badProdBody := mustPostForm(t, cli, srv.URL+"/checkout", url.Values{
		"product_id": {"unknown-sku"},
		"quantity":   {"1"},
	})
	if badProdResp.StatusCode != http.StatusBadRequest || !strings.Contains(badProdBody, `data-testid="checkout-error"`) {
		t.Fatalf("bad product status = %d", badProdResp.StatusCode)
	}

	badQtyResp, badQtyBody := mustPostForm(t, cli, srv.URL+"/checkout", url.Values{
		"product_id": {"prod-course"},
		"quantity":   {"4"}, // MaxQty = 3
	})
	if badQtyResp.StatusCode != http.StatusBadRequest || !strings.Contains(badQtyBody, `data-testid="checkout-error"`) {
		t.Fatalf("over-max qty status = %d", badQtyResp.StatusCode)
	}

	zeroQtyResp, _ := mustPostForm(t, cli, srv.URL+"/checkout", url.Values{
		"product_id": {"prod-widget"},
		"quantity":   {"0"},
	})
	if zeroQtyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("zero qty status = %d, want 400", zeroQtyResp.StatusCode)
	}

	// Valid step 1 redirects to /checkout/address.
	step1Resp, _ := mustPostForm(t, cli, srv.URL+"/checkout", url.Values{
		"product_id": {"prod-scanner"},
		"quantity":   {"2"},
	})
	if step1Resp.StatusCode != http.StatusSeeOther || step1Resp.Header.Get("Location") != "/checkout/address" {
		t.Fatalf("step1 redirect = (%d, %q)", step1Resp.StatusCode, step1Resp.Header.Get("Location"))
	}

	addrPage, _ := cli.Get(srv.URL + "/checkout/address")
	addrHTML := readBody(t, addrPage)
	if !strings.Contains(addrHTML, `data-testid="cart-summary"`) || !strings.Contains(addrHTML, "$98.00") {
		t.Fatalf("cart summary missing expected total $98.00: %s", addrHTML)
	}

	// Invalid postal code rejected.
	badAddrResp, badAddrBody := mustPostForm(t, cli, srv.URL+"/checkout/address", url.Values{
		"recipient_name": {"QA Buyer"},
		"street":         {"123 Lab Avenue"},
		"city":           {"Jakarta"},
		"postal_code":    {"ABC"},
	})
	if badAddrResp.StatusCode != http.StatusBadRequest || !strings.Contains(badAddrBody, `data-testid="checkout-address-error"`) {
		t.Fatalf("invalid postal response = (%d, %s)", badAddrResp.StatusCode, badAddrBody)
	}

	// Valid address produces deterministic order confirmation.
	okAddrResp, _ := mustPostForm(t, cli, srv.URL+"/checkout/address", url.Values{
		"recipient_name": {"QA Buyer"},
		"street":         {"123 Lab Avenue"},
		"city":           {"Jakarta"},
		"postal_code":    {"12345"},
	})
	if okAddrResp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(okAddrResp.Header.Get("Location"), "/checkout/confirmation?order_id=ORD-0001") {
		t.Fatalf("order confirmation redirect = (%d, %q)", okAddrResp.StatusCode, okAddrResp.Header.Get("Location"))
	}

	confResp, _ := cli.Get(srv.URL + okAddrResp.Header.Get("Location"))
	confHTML := readBody(t, confResp)
	if confResp.StatusCode != http.StatusOK || !strings.Contains(confHTML, `data-testid="checkout-confirmation"`) || !strings.Contains(confHTML, "ORD-0001") {
		t.Fatalf("confirmation page mismatch: %s", confHTML)
	}
}

func TestCaptchaGateAndControlledSecurityFixturesAndReset(t *testing.T) {
	t.Parallel()
	a := app.New(app.Config{})
	srv, cli := newTestClient(t, a.Handler())

	// CAPTCHA GET exposes mock challenge markers; POST deterministically returns 403 blocked (zero bypass).
	capGet, err := cli.Get(srv.URL + "/captcha-gate")
	if err != nil {
		t.Fatalf("GET /captcha-gate: %v", err)
	}
	capHTML := readBody(t, capGet)
	if capGet.StatusCode != http.StatusOK || !strings.Contains(capHTML, `data-testid="mock-captcha"`) || !strings.Contains(capHTML, `data-testid="captcha-challenge"`) {
		t.Fatalf("unexpected /captcha-gate response: %d", capGet.StatusCode)
	}

	capPost, capPostHTML := mustPostForm(t, cli, srv.URL+"/captcha-gate", url.Values{"challenge_token": {"bypass-attempt"}})
	if capPost.StatusCode != http.StatusForbidden || !strings.Contains(capPostHTML, `data-testid="captcha-blocked"`) {
		t.Fatalf("POST /captcha-gate = (%d, %s), want 403 captcha-blocked", capPost.StatusCode, capPostHTML)
	}

	// Controlled security fixtures expose intentional findings strictly under /security-lab*.
	reqCORS, _ := http.NewRequest(http.MethodGet, srv.URL+"/security-lab/api/info", nil)
	reqCORS.Header.Set("Origin", "https://scanner.lab")
	corsResp, err := cli.Do(reqCORS)
	if err != nil {
		t.Fatalf("GET /security-lab/api/info: %v", err)
	}
	corsBody := readBody(t, corsResp)
	if corsResp.Header.Get("Access-Control-Allow-Origin") != "https://scanner.lab" {
		t.Fatalf("expected permissive Origin reflection, got %q", corsResp.Header.Get("Access-Control-Allow-Origin"))
	}
	if corsResp.Header.Get("X-Frame-Options") != "" || corsResp.Header.Get("Content-Security-Policy") != "" {
		t.Fatal("expected /security-lab* to intentionally omit CSP and X-Frame-Options")
	}
	if !strings.Contains(corsResp.Header.Get("X-Powered-By"), "SentriqDummyFixture") {
		t.Fatalf("expected verbose X-Powered-By banner, got %q", corsResp.Header.Get("X-Powered-By"))
	}
	var infoJSON map[string]any
	if err := json.Unmarshal([]byte(corsBody), &infoJSON); err != nil {
		t.Fatalf("invalid security-lab info json: %v", err)
	}

	reflectResp, _ := cli.Get(srv.URL + "/security-lab/reflect?q=SENTRIQ_PROBE_42")
	reflectBody := readBody(t, reflectResp)
	if !strings.Contains(reflectBody, "SENTRIQ_PROBE_42") {
		t.Fatal("expected deterministic reflected query probe on /security-lab/reflect")
	}

	// Reset restores clean initial counts.
	_, _ = mustPostForm(t, cli, srv.URL+"/feedback", url.Values{
		"name": {"Tester"}, "email": {"t@dummy.lab"}, "rating": {"5"}, "message": {"Feedback entry before reset."},
	})
	resetResp, err := cli.Post(srv.URL+"/__test/reset", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /__test/reset: %v", err)
	}
	_ = readBody(t, resetResp)
	if resetResp.StatusCode != http.StatusOK {
		t.Fatalf("reset status = %d", resetResp.StatusCode)
	}
	homeAfterReset, _ := cli.Get(srv.URL + "/")
	homeHTML := readBody(t, homeAfterReset)
	if !strings.Contains(homeHTML, `data-testid="metric-feedbacks">0<`) {
		t.Fatalf("expected 0 feedbacks after reset, got: %s", homeHTML)
	}
}
