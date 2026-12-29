package app

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// SessionCookieName identifies the synthetic session cookie issued by /login.
	SessionCookieName = "sentriq_dummy_session"
	defaultSessionTTL = 30 * time.Minute
)

var (
	usernameRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)
	postalCodeRe = regexp.MustCompile(`^[0-9]{5}$`)
)

// Config configures the deterministic in-memory dummy application.
type Config struct {
	Logger     *slog.Logger
	SessionTTL time.Duration
	Clock      func() time.Time
}

// User holds synthetic account metadata with salted SHA-256 credentials (never exposed in responses/logs).
type User struct {
	Username     string
	Email        string
	Role         string
	DisplayName  string
	Age          int
	Website      string
	Bio          string
	Salt         string
	PasswordHash string
}

// Session represents an active synthetic browser session.
type Session struct {
	ID        string
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// FeedbackEntry stores a validated feedback submission.
type FeedbackEntry struct {
	ID      string
	Name    string
	Email   string
	Rating  int
	Message string
}

// Product defines a static catalog entry for deterministic checkout testing.
type Product struct {
	ID         string
	Name       string
	PriceCents int64
	MaxQty     int
}

// CartDraft holds step-1 product selection bound to the authenticated session.
type CartDraft struct {
	ProductID   string
	ProductName string
	UnitCents   int64
	Quantity    int
	TotalCents  int64
}

// Order represents a completed synthetic checkout order.
type Order struct {
	ID            string
	Username      string
	ProductID     string
	ProductName   string
	Quantity      int
	TotalCents    int64
	RecipientName string
	Street        string
	City          string
	PostalCode    string
	CreatedAt     time.Time
}

// App implements the self-contained deterministic multi-flow web application.
type App struct {
	logger     *slog.Logger
	sessionTTL time.Duration
	clock      func() time.Time
	products   []Product

	mu         sync.RWMutex
	users      map[string]User // keyed by lowercase username
	emails     map[string]string
	sessions   map[string]Session
	feedbacks  []FeedbackEntry
	carts      map[string]CartDraft
	orders        map[string]Order
	orderSeq      int
	feedbackSq    int
	ssrfCallbacks map[string]time.Time
}

// SyntheticTraversalCanary is a non-sensitive canary served only by the isolated lab fixture.
const SyntheticTraversalCanary = "SENTRIQ_SYNTHETIC_CANARY_9f3a7c1e"

// New constructs a deterministic App pre-seeded with synthetic users and products.
func New(cfg Config) *App {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}

	a := &App{
		logger:     logger,
		sessionTTL: ttl,
		clock:      clk,
		products: []Product{
			{ID: "prod-widget", Name: "Security Audit Handbook", PriceCents: 2500, MaxQty: 10},
			{ID: "prod-scanner", Name: "Hardware Token Key", PriceCents: 4900, MaxQty: 5},
			{ID: "prod-course", Name: "API Testing Lab Pass", PriceCents: 9900, MaxQty: 3},
		},
	}
	a.Reset()
	return a
}

// Reset restores synthetic users, sessions, feedback, carts, and orders to initial deterministic seed state.
func (a *App) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.users = make(map[string]User)
	a.emails = make(map[string]string)
	a.sessions = make(map[string]Session)
	a.feedbacks = make([]FeedbackEntry, 0, 8)
	a.carts = make(map[string]CartDraft)
	a.orders = make(map[string]Order)
	a.orderSeq = 0
	a.feedbackSq = 0
	a.ssrfCallbacks = make(map[string]time.Time)

	a.seedUserLocked("qa_demo", "qa_demo@dummy.lab", "SentriqDemo#2026", "customer", "QA Demo User", 28, "https://dummy-shop.lab", "Default QA automation account")
	a.seedUserLocked("qa_second", "qa_second@dummy.lab", "SecondPass#2026", "customer", "QA Secondary User", 32, "", "Secondary synthetic test account")
}

func (a *App) seedUserLocked(username, email, password, role, displayName string, age int, website, bio string) {
	salt := "seed-" + strings.ToLower(username)
	u := User{
		Username:     username,
		Email:        strings.ToLower(email),
		Role:         role,
		DisplayName:  displayName,
		Age:          age,
		Website:      website,
		Bio:          bio,
		Salt:         salt,
		PasswordHash: hashPassword(salt, password),
	}
	a.users[strings.ToLower(username)] = u
	a.emails[strings.ToLower(email)] = strings.ToLower(username)
}

// Handler returns the HTTP mux enforcing default security headers on standard flows and
// controlled intentional misconfigurations strictly on /security-lab* & /robots.txt.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", a.handleHealthz)
	mux.HandleFunc("GET /robots.txt", a.handleRobotsTxt)
	mux.HandleFunc("POST /__test/reset", a.handleTestReset)

	mux.HandleFunc("GET /{$}", a.withStandardSecurityHeaders(a.handleHome))

	mux.HandleFunc("GET /register", a.withStandardSecurityHeaders(a.handleRegisterGet))
	mux.HandleFunc("POST /register", a.withStandardSecurityHeaders(a.handleRegisterPost))

	mux.HandleFunc("GET /login", a.withStandardSecurityHeaders(a.handleLoginGet))
	mux.HandleFunc("POST /login", a.withStandardSecurityHeaders(a.handleLoginPost))
	mux.HandleFunc("GET /dashboard", a.withStandardSecurityHeaders(a.handleDashboard))
	mux.HandleFunc("POST /logout", a.withStandardSecurityHeaders(a.handleLogout))

	mux.HandleFunc("GET /feedback", a.withStandardSecurityHeaders(a.handleFeedbackGet))
	mux.HandleFunc("POST /feedback", a.withStandardSecurityHeaders(a.handleFeedbackPost))

	mux.HandleFunc("GET /profile", a.withStandardSecurityHeaders(a.handleProfileGet))
	mux.HandleFunc("POST /profile", a.withStandardSecurityHeaders(a.handleProfilePost))

	mux.HandleFunc("GET /checkout", a.withStandardSecurityHeaders(a.handleCheckoutGet))
	mux.HandleFunc("POST /checkout", a.withStandardSecurityHeaders(a.handleCheckoutPost))
	mux.HandleFunc("GET /checkout/address", a.withStandardSecurityHeaders(a.handleCheckoutAddressGet))
	mux.HandleFunc("POST /checkout/address", a.withStandardSecurityHeaders(a.handleCheckoutAddressPost))
	mux.HandleFunc("GET /checkout/confirmation", a.withStandardSecurityHeaders(a.handleCheckoutConfirmationGet))

	mux.HandleFunc("GET /captcha-gate", a.withStandardSecurityHeaders(a.handleCaptchaGet))
	mux.HandleFunc("POST /captcha-gate", a.withStandardSecurityHeaders(a.handleCaptchaPost))

	// Controlled Security Lab routes (intentional missing security headers, reflection probe, verbose header).
	mux.HandleFunc("GET /security-lab", a.handleSecurityLab)
	mux.HandleFunc("GET /security-lab/reflect", a.handleSecurityLabReflect)
	mux.HandleFunc("GET /security-lab/api/info", a.handleSecurityLabInfo)
	mux.HandleFunc("GET /security-lab/debug-info", a.handleSecurityLabDebugInfo)
	mux.HandleFunc("GET /security-lab/ssrf/fetch", a.handleSecurityLabSSRFFetch)
	mux.HandleFunc("GET /security-lab/ssrf/callback", a.handleSecurityLabSSRFCallback)
	mux.HandleFunc("GET /security-lab/ssrf/status", a.handleSecurityLabSSRFStatus)
	mux.HandleFunc("GET /security-lab/files", a.handleSecurityLabFiles)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.logger.Info("http_access", slog.String("method", r.Method), slog.String("path", r.URL.Path))
		mux.ServeHTTP(w, r)
	})
}

func (a *App) withStandardSecurityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
		next(w, r)
	}
}

func (a *App) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok","service":"sentriq-dummy-web-app"}`))
}

func (a *App) handleRobotsTxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("User-agent: *\nDisallow: /security-lab/debug-info\n"))
}

func (a *App) handleTestReset(w http.ResponseWriter, _ *http.Request) {
	a.Reset()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"reset"}`))
}

func (a *App) handleHome(w http.ResponseWriter, r *http.Request) {
	sess := a.currentSession(r)
	a.mu.RLock()
	uc, fc, oc := len(a.users), len(a.feedbacks), len(a.orders)
	a.mu.RUnlock()
	writeHTML(w, http.StatusOK, renderHomePage(sess, uc, fc, oc))
}

func (a *App) handleRegisterGet(w http.ResponseWriter, r *http.Request) {
	writeHTML(w, http.StatusOK, renderRegisterPage(a.currentSession(r), "", "", ""))
}

func (a *App) handleRegisterPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeHTML(w, http.StatusBadRequest, renderRegisterPage(a.currentSession(r), "", "", "Malformed form submission"))
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("confirm_password")
	sess := a.currentSession(r)

	if username == "" || email == "" || password == "" || confirm == "" {
		writeHTML(w, http.StatusBadRequest, renderRegisterPage(sess, username, email, "All registration fields are required"))
		return
	}
	if !usernameRe.MatchString(username) {
		writeHTML(w, http.StatusBadRequest, renderRegisterPage(sess, username, email, "Username must be 3-32 characters (letters, digits, ., _, -)"))
		return
	}
	parsedMail, mailErr := mail.ParseAddress(email)
	if mailErr != nil || parsedMail.Address != email || !strings.Contains(email, "@") {
		writeHTML(w, http.StatusBadRequest, renderRegisterPage(sess, username, email, "Invalid email address format"))
		return
	}
	if len(password) < 8 || len(password) > 128 {
		writeHTML(w, http.StatusBadRequest, renderRegisterPage(sess, username, email, "Password must be 8-128 characters"))
		return
	}
	if password != confirm {
		writeHTML(w, http.StatusBadRequest, renderRegisterPage(sess, username, email, "Password and confirmation do not match"))
		return
	}

	lowerUser := strings.ToLower(username)
	lowerEmail := strings.ToLower(email)

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.users[lowerUser]; exists {
		writeHTML(w, http.StatusConflict, renderRegisterPage(sess, username, email, "Username or email is already registered"))
		return
	}
	if _, exists := a.emails[lowerEmail]; exists {
		writeHTML(w, http.StatusConflict, renderRegisterPage(sess, username, email, "Username or email is already registered"))
		return
	}

	salt, err := randomHex(12)
	if err != nil {
		writeHTML(w, http.StatusInternalServerError, renderRegisterPage(sess, username, email, "Internal error creating account"))
		return
	}
	a.users[lowerUser] = User{
		Username:     username,
		Email:        lowerEmail,
		Role:         "customer",
		DisplayName:  username,
		Age:          21,
		Salt:         salt,
		PasswordHash: hashPassword(salt, password),
	}
	a.emails[lowerEmail] = lowerUser

	http.Redirect(w, r, "/login?registered=1", http.StatusSeeOther)
}

func (a *App) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	notice := ""
	switch {
	case r.URL.Query().Get("registered") == "1":
		notice = "Account created successfully. Please sign in."
	case r.URL.Query().Get("expired") == "1":
		notice = "Session expired or authentication required. Please sign in."
	case r.URL.Query().Get("logged_out") == "1":
		notice = "You have signed out."
	}
	writeHTML(w, http.StatusOK, renderLoginPage(a.currentSession(r), "", notice, ""))
}

func (a *App) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeHTML(w, http.StatusBadRequest, renderLoginPage(a.currentSession(r), "", "", "Malformed login form"))
		return
	}
	identifier := strings.TrimSpace(r.PostFormValue("identifier"))
	password := r.PostFormValue("password")
	if identifier == "" || password == "" {
		writeHTML(w, http.StatusBadRequest, renderLoginPage(a.currentSession(r), identifier, "", "Username/email and password are required"))
		return
	}

	lowerIdent := strings.ToLower(identifier)
	a.mu.Lock()
	defer a.mu.Unlock()

	userKey := lowerIdent
	if mapped, ok := a.emails[lowerIdent]; ok {
		userKey = mapped
	}
	u, exists := a.users[userKey]
	if !exists || !verifyPassword(u.Salt, u.PasswordHash, password) {
		writeHTML(w, http.StatusUnauthorized, renderLoginPage(nil, identifier, "", "Invalid credentials"))
		return
	}

	sid, err := randomHex(24)
	if err != nil {
		writeHTML(w, http.StatusInternalServerError, renderLoginPage(nil, identifier, "", "Session creation failed"))
		return
	}
	now := a.clock()
	sess := Session{
		ID:        sid,
		Username:  u.Username,
		CreatedAt: now,
		ExpiresAt: now.Add(a.sessionTTL),
	}
	a.sessions[sid] = sess

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(a.sessionTTL.Seconds()),
	})
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (a *App) handleDashboard(w http.ResponseWriter, r *http.Request) {
	u, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	writeHTML(w, http.StatusOK, renderDashboardPage(u, sess))
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	clearSessionCookie(w)
	http.Redirect(w, r, "/login?logged_out=1", http.StatusSeeOther)
}

func (a *App) handleFeedbackGet(w http.ResponseWriter, r *http.Request) {
	sess := a.currentSession(r)
	a.mu.RLock()
	items := append([]FeedbackEntry(nil), a.feedbacks...)
	a.mu.RUnlock()
	writeHTML(w, http.StatusOK, renderFeedbackPage(sess, "", "", "5", "", "", "", items))
}

func (a *App) handleFeedbackPost(w http.ResponseWriter, r *http.Request) {
	sess := a.currentSession(r)
	if err := r.ParseForm(); err != nil {
		a.mu.RLock()
		items := append([]FeedbackEntry(nil), a.feedbacks...)
		a.mu.RUnlock()
		writeHTML(w, http.StatusBadRequest, renderFeedbackPage(sess, "", "", "", "", "", "Invalid form body", items))
		return
	}

	name := strings.TrimSpace(r.PostFormValue("name"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	ratingStr := strings.TrimSpace(r.PostFormValue("rating"))
	message := strings.TrimSpace(r.PostFormValue("message"))

	var errMsg string
	rating, ratingErr := strconv.Atoi(ratingStr)
	parsedMail, mailErr := mail.ParseAddress(email)
	switch {
	case len([]rune(name)) < 2 || len([]rune(name)) > 60:
		errMsg = "Name must be between 2 and 60 characters"
	case email == "" || len(email) > 120 || mailErr != nil || parsedMail.Address != email:
		errMsg = "Please provide a valid email address"
	case ratingErr != nil || rating < 1 || rating > 5:
		errMsg = "Rating must be an integer between 1 and 5"
	case len([]rune(message)) < 10 || len([]rune(message)) > 500:
		errMsg = "Message must be between 10 and 500 characters"
	}

	a.mu.Lock()
	if errMsg != "" {
		items := append([]FeedbackEntry(nil), a.feedbacks...)
		a.mu.Unlock()
		writeHTML(w, http.StatusBadRequest, renderFeedbackPage(sess, name, email, ratingStr, message, "", errMsg, items))
		return
	}
	a.feedbackSq++
	a.feedbacks = append(a.feedbacks, FeedbackEntry{
		ID:      fmt.Sprintf("FB-%04d", a.feedbackSq),
		Name:    name,
		Email:   email,
		Rating:  rating,
		Message: message,
	})
	items := append([]FeedbackEntry(nil), a.feedbacks...)
	a.mu.Unlock()

	writeHTML(w, http.StatusOK, renderFeedbackPage(sess, "", "", "5", "", "Thank you! Feedback submitted successfully.", "", items))
}

func (a *App) handleProfileGet(w http.ResponseWriter, r *http.Request) {
	u, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	writeHTML(w, http.StatusOK, renderProfilePage(sess, u.DisplayName, strconv.Itoa(u.Age), u.Website, u.Bio, "", ""))
}

func (a *App) handleProfilePost(w http.ResponseWriter, r *http.Request) {
	u, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		writeHTML(w, http.StatusBadRequest, renderProfilePage(sess, u.DisplayName, strconv.Itoa(u.Age), u.Website, u.Bio, "", "Invalid form submission"))
		return
	}

	displayName := strings.TrimSpace(r.PostFormValue("display_name"))
	ageStr := strings.TrimSpace(r.PostFormValue("age"))
	website := strings.TrimSpace(r.PostFormValue("website"))
	bio := strings.TrimSpace(r.PostFormValue("bio"))

	var errMsg string
	age, ageErr := strconv.Atoi(ageStr)
	switch {
	case len([]rune(displayName)) < 2 || len([]rune(displayName)) > 50:
		errMsg = "Display name must be between 2 and 50 characters"
	case ageErr != nil || age < 18 || age > 120:
		errMsg = "Age must be between 18 and 120"
	case len([]rune(bio)) > 250:
		errMsg = "Bio must be at most 250 characters"
	case website != "":
		if len(website) > 200 {
			errMsg = "Website URL must be at most 200 characters"
		} else if pu, pErr := url.Parse(website); pErr != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			errMsg = "Website must be a valid http:// or https:// URL"
		}
	}

	if errMsg != "" {
		writeHTML(w, http.StatusBadRequest, renderProfilePage(sess, displayName, ageStr, website, bio, "", errMsg))
		return
	}

	a.mu.Lock()
	key := strings.ToLower(u.Username)
	stored := a.users[key]
	stored.DisplayName = displayName
	stored.Age = age
	stored.Website = website
	stored.Bio = bio
	a.users[key] = stored
	a.mu.Unlock()

	writeHTML(w, http.StatusOK, renderProfilePage(sess, displayName, strconv.Itoa(age), website, bio, "Profile updated successfully.", ""))
}

func (a *App) handleCheckoutGet(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	writeHTML(w, http.StatusOK, renderCheckoutPage(sess, a.products, a.products[0].ID, "1", ""))
}

func (a *App) handleCheckoutPost(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		writeHTML(w, http.StatusBadRequest, renderCheckoutPage(sess, a.products, "", "1", "Invalid checkout form"))
		return
	}
	prodID := strings.TrimSpace(r.PostFormValue("product_id"))
	qtyStr := strings.TrimSpace(r.PostFormValue("quantity"))

	prod, found := a.findProduct(prodID)
	if !found {
		writeHTML(w, http.StatusBadRequest, renderCheckoutPage(sess, a.products, prodID, qtyStr, "Selected product is unknown"))
		return
	}
	qty, err := strconv.Atoi(qtyStr)
	if err != nil || qty < 1 || qty > prod.MaxQty {
		writeHTML(w, http.StatusBadRequest, renderCheckoutPage(sess, a.products, prodID, qtyStr, fmt.Sprintf("Quantity for %s must be between 1 and %d", prod.Name, prod.MaxQty)))
		return
	}

	a.mu.Lock()
	a.carts[sess.ID] = CartDraft{
		ProductID:   prod.ID,
		ProductName: prod.Name,
		UnitCents:   prod.PriceCents,
		Quantity:    qty,
		TotalCents:  prod.PriceCents * int64(qty),
	}
	a.mu.Unlock()

	http.Redirect(w, r, "/checkout/address", http.StatusSeeOther)
}

func (a *App) handleCheckoutAddressGet(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	a.mu.RLock()
	cart, hasCart := a.carts[sess.ID]
	a.mu.RUnlock()
	if !hasCart {
		http.Redirect(w, r, "/checkout", http.StatusSeeOther)
		return
	}
	writeHTML(w, http.StatusOK, renderCheckoutAddressPage(sess, cart, "", "", "", "", ""))
}

func (a *App) handleCheckoutAddressPost(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	a.mu.RLock()
	cart, hasCart := a.carts[sess.ID]
	a.mu.RUnlock()
	if !hasCart {
		http.Redirect(w, r, "/checkout", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeHTML(w, http.StatusBadRequest, renderCheckoutAddressPage(sess, cart, "", "", "", "", "Invalid address form"))
		return
	}

	recipient := strings.TrimSpace(r.PostFormValue("recipient_name"))
	street := strings.TrimSpace(r.PostFormValue("street"))
	city := strings.TrimSpace(r.PostFormValue("city"))
	postal := strings.TrimSpace(r.PostFormValue("postal_code"))

	var errMsg string
	switch {
	case len([]rune(recipient)) < 2 || len([]rune(recipient)) > 80:
		errMsg = "Recipient name must be 2-80 characters"
	case len([]rune(street)) < 5 || len([]rune(street)) > 120:
		errMsg = "Street address must be 5-120 characters"
	case len([]rune(city)) < 2 || len([]rune(city)) > 60:
		errMsg = "City must be 2-60 characters"
	case !postalCodeRe.MatchString(postal):
		errMsg = "Postal code must be exactly 5 digits"
	}

	if errMsg != "" {
		writeHTML(w, http.StatusBadRequest, renderCheckoutAddressPage(sess, cart, recipient, street, city, postal, errMsg))
		return
	}

	a.mu.Lock()
	a.orderSeq++
	orderID := fmt.Sprintf("ORD-%04d", a.orderSeq)
	a.orders[orderID] = Order{
		ID:            orderID,
		Username:      sess.Username,
		ProductID:     cart.ProductID,
		ProductName:   cart.ProductName,
		Quantity:      cart.Quantity,
		TotalCents:    cart.TotalCents,
		RecipientName: recipient,
		Street:        street,
		City:          city,
		PostalCode:    postal,
		CreatedAt:     a.clock(),
	}
	delete(a.carts, sess.ID)
	a.mu.Unlock()

	http.Redirect(w, r, "/checkout/confirmation?order_id="+url.QueryEscape(orderID), http.StatusSeeOther)
}

func (a *App) handleCheckoutConfirmationGet(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := a.requireSessionUser(w, r)
	if !ok {
		return
	}
	orderID := strings.TrimSpace(r.URL.Query().Get("order_id"))
	a.mu.RLock()
	ord, exists := a.orders[orderID]
	a.mu.RUnlock()
	if !exists || ord.Username != sess.Username {
		writeHTML(w, http.StatusNotFound, renderLayout("Order Not Found", `<section class="card"><div class="alert-error" data-testid="order-not-found">Order not found.</div></section>`, sess))
		return
	}
	writeHTML(w, http.StatusOK, renderCheckoutConfirmationPage(sess, ord))
}

func (a *App) handleCaptchaGet(w http.ResponseWriter, r *http.Request) {
	writeHTML(w, http.StatusOK, renderCaptchaGatePage(a.currentSession(r), false))
}

func (a *App) handleCaptchaPost(w http.ResponseWriter, r *http.Request) {
	// Intentionally refuses all automated submissions so SENTRIQ E6-T03 validates BLOCKED status without bypass.
	writeHTML(w, http.StatusForbidden, renderCaptchaGatePage(a.currentSession(r), true))
}

// Controlled Security Lab Handlers (intentionally omit security headers, reflect non-destructive probe params, etc.)

func (a *App) handleSecurityLab(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, "")
	writeHTML(w, http.StatusOK, renderSecurityLabPage(a.currentSession(r), html.EscapeString(strings.TrimSpace(r.URL.Query().Get("q")))))
}

func (a *App) handleSecurityLabReflect(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, "")
	// Intentional controlled reflected input test fixture (harmless HTML echo, zero OS command/DB/SSRF sink).
	rawProbe := r.URL.Query().Get("q")
	writeHTML(w, http.StatusOK, renderSecurityLabPage(a.currentSession(r), rawProbe))
}

func (a *App) handleSecurityLabInfo(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, r.Header.Get("Origin"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"service": "sentriq-dummy-web-app",
		"mode":    "controlled_security_fixture",
		"intentional_findings": []string{
			"missing_csp_xfo_nosniff_headers",
			"permissive_origin_reflection",
			"x_powered_by_disclosure",
			"reflected_query_probe",
		},
	})
}

func (a *App) handleSecurityLabDebugInfo(w http.ResponseWriter, _ *http.Request) {
	setIntentionalLabHeaders(w, "")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"fixture_mode":"lab","secret_exposure":false,"note":"Synthetic endpoint referenced in robots.txt"}`))
}

var (
	ssrfTokenRe         = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)
	traversalPayloadLit = "../../../../sentriq-lab-canary.txt"
)

// handleSecurityLabSSRFFetch is a synthetic SSRF fixture that only permits the
// isolated in-fixture callback sink on the exact target host; metadata, loopback,
// internal non-lab, and arbitrary external destinations are explicitly rejected.
func (a *App) handleSecurityLabSSRFFetch(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, "")
	w.Header().Set("Content-Type", "application/json")
	rawDest := strings.TrimSpace(r.URL.Query().Get("url"))
	dest, err := url.Parse(rawDest)
	if rawDest == "" || err != nil || dest.Scheme != "http" || dest.Host == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"fetched": false, "error": "invalid_destination"})
		return
	}
	host := strings.ToLower(dest.Hostname())
	blocked := host == "localhost" || host == "::1" || host == "169.254.169.254" ||
		strings.Contains(host, "metadata") || host == "100.100.100.200" || host == "169.254.170.2"
	if blocked || !strings.EqualFold(dest.Host, r.Host) || dest.Path != "/security-lab/ssrf/callback" {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"fetched": false, "error": "destination_blocked"})
		return
	}
	token := strings.TrimSpace(dest.Query().Get("token"))
	if !ssrfTokenRe.MatchString(token) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"fetched": false, "error": "invalid_token"})
		return
	}
	a.mu.Lock()
	a.ssrfCallbacks[token] = a.clock()
	a.mu.Unlock()
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"fetched":           true,
		"destination":       "isolated-sink",
		"callback_received": true,
	})
}

// handleSecurityLabSSRFCallback is the synthetic isolated callback sink endpoint.
func (a *App) handleSecurityLabSSRFCallback(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, "")
	w.Header().Set("Content-Type", "application/json")
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if !ssrfTokenRe.MatchString(token) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"callback_received": false})
		return
	}
	a.mu.Lock()
	a.ssrfCallbacks[token] = a.clock()
	a.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"callback_received": true, "destination": "isolated-sink"})
}

// handleSecurityLabSSRFStatus reports whether the isolated synthetic callback sink saw the token.
func (a *App) handleSecurityLabSSRFStatus(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, "")
	w.Header().Set("Content-Type", "application/json")
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if !ssrfTokenRe.MatchString(token) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"callback_received": false, "error": "invalid_token"})
		return
	}
	a.mu.RLock()
	_, seen := a.ssrfCallbacks[token]
	a.mu.RUnlock()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"callback_received": seen,
		"destination":       "isolated-sink",
	})
}

// handleSecurityLabFiles is a bounded synthetic path-traversal fixture. It serves a
// fixed non-sensitive canary only for the exact documented traversal payload and
// never accesses the host filesystem.
func (a *App) handleSecurityLabFiles(w http.ResponseWriter, r *http.Request) {
	setIntentionalLabHeaders(w, "")
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if rawPath != traversalPayloadLit {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "file_not_found"})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("SENTRIQ synthetic lab canary: " + SyntheticTraversalCanary + "\n"))
}

func setIntentionalLabHeaders(w http.ResponseWriter, origin string) {
	// Intentional Misconfiguration: missing X-Frame-Options, CSP, X-Content-Type-Options, Referrer-Policy,
	// plus verbose X-Powered-By header disclosure and permissive CORS reflection when Origin is provided.
	w.Header().Set("X-Powered-By", "SentriqDummyFixture/0.1 (demo-insecure-headers)")
	if strings.TrimSpace(origin) != "" {
		w.Header().Set("Access-Control-Allow-Origin", strings.TrimSpace(origin))
	}
}

func (a *App) currentSession(r *http.Request) *Session {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil
	}
	now := a.clock()
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, exists := a.sessions[c.Value]
	if !exists {
		return nil
	}
	if !now.Before(sess.ExpiresAt) {
		delete(a.sessions, c.Value)
		return nil
	}
	copySess := sess
	return &copySess
}

func (a *App) requireSessionUser(w http.ResponseWriter, r *http.Request) (User, *Session, bool) {
	sess := a.currentSession(r)
	if sess == nil {
		clearSessionCookie(w)
		http.Redirect(w, r, "/login?expired=1", http.StatusSeeOther)
		return User{}, nil, false
	}
	a.mu.RLock()
	u, exists := a.users[strings.ToLower(sess.Username)]
	a.mu.RUnlock()
	if !exists {
		clearSessionCookie(w)
		http.Redirect(w, r, "/login?expired=1", http.StatusSeeOther)
		return User{}, nil, false
	}
	return u, sess, true
}

func (a *App) findProduct(id string) (Product, bool) {
	for _, p := range a.products {
		if p.ID == id {
			return p, true
		}
	}
	return Product{}, false
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func hashPassword(salt, password string) string {
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return hex.EncodeToString(sum[:])
}

func verifyPassword(salt, expectedHex, candidate string) bool {
	got := hashPassword(salt, candidate)
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedHex)) == 1
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
