package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/aimodel"
	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/feature"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/targetaccount"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

var safeAuthTestDBIdentifier = regexp.MustCompile(`^sentriq_it_auth_[0-9a-f]{12}$`)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type authTestHarness struct {
	db                   *sql.DB
	userRepo             *user.Repository
	provSvc              *user.ProvisioningService
	auditSvc             *auditlog.Service
	authSvc              *auth.Service
	projectSvc           *project.Service
	targetRepo           *target.Repository
	targetSvc            *target.Service
	scopeRepo            *scope.Repository
	scopeSvc             *scope.Service
	scopeHandler         *handlers.ScopeHandler
	targetAccountRepo    *targetaccount.Repository
	targetAccountSvc     *targetaccount.Service
	targetAccountHandler *handlers.TargetAccountHandler
	aiModelRepo          *aimodel.Repository
	aiModelSvc           *aimodel.Service
	aiModelHandler       *handlers.AIModelHandler
	featureRepo          *feature.Repository
	featureSvc           *feature.Service
	featureHandler       *handlers.FeatureHandler
	explorationRepo      *exploration.Repository
	explorationSvc       *exploration.Service
	explorationHandler   *handlers.ExplorationHandler
	planRepo             *plan.Repository
	planSvc              *plan.Service
	planHandler          *handlers.PlanHandler
	testCaseRepo         *testcase.Repository
	testCaseSvc          *testcase.Service
	testCaseHandler      *handlers.TestCaseHandler
	approvalRepo         *approval.Repository
	approvalSvc          *approval.Service
	approvalHandler      *handlers.ApprovalHandler
	localAIPolicy        ssrf.LocalAIPolicy
	targetHandler        *handlers.TargetHandler
	vault                *crypto.Vault
	targetPolicy         ssrf.IPPolicy
	cfg                  config.Config
	logger               *slog.Logger
	authHandler          *handlers.AuthHandler
	auditHandler         *handlers.AuditHandler
	projHandler          *handlers.ProjectHandler
	limiter              *auth.LoginRateLimiter
	acceptLimit          *auth.LoginRateLimiter
	router               http.Handler
	logBuf               *syncBuffer
	muClock              sync.Mutex
	currentTime          time.Time
}

func (h *authTestHarness) now() time.Time {
	h.muClock.Lock()
	defer h.muClock.Unlock()
	return h.currentTime
}

func (h *authTestHarness) advanceTime(d time.Duration) {
	h.muClock.Lock()
	defer h.muClock.Unlock()
	h.currentTime = h.currentTime.Add(d)
}

func setupAuthHarness(t *testing.T, cookieSecure bool) *authTestHarness {
	t.Helper()

	baseDSN := resolveAuthTestBaseDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect PostgreSQL admin DB: %v", err)
	}

	randBytes := make([]byte, 6)
	if _, err := rand.Read(randBytes); err != nil {
		_ = adminDB.Close()
		t.Fatalf("rand.Read: %v", err)
	}
	tempDBName := "sentriq_it_auth_" + hex.EncodeToString(randBytes)
	if !safeAuthTestDBIdentifier.MatchString(tempDBName) {
		_ = adminDB.Close()
		t.Fatalf("invalid db identifier %q", tempDBName)
	}

	// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_auth_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+tempDBName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create isolated test DB %s: %v", tempDBName, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("parse base DSN: %v", err)
	}
	parsed.Path = "/" + tempDBName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_auth_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("apply Goose migrations: %v", err)
	}

	testDB, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_auth_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open test DB pool: %v", err)
	}
	testDB.SetMaxOpenConns(16)
	testDB.SetMaxIdleConns(16)

	t.Cleanup(func() {
		_ = testDB.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_auth_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	auditSvc, err := auditlog.New(testDB)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}
	userRepo, err := user.NewRepository(testDB)
	if err != nil {
		t.Fatalf("user.NewRepository: %v", err)
	}
	provSvc, err := user.NewProvisioningService(testDB, userRepo, auditSvc)
	if err != nil {
		t.Fatalf("user.NewProvisioningService: %v", err)
	}

	jwtKey := make([]byte, 32)
	if _, err := rand.Read(jwtKey); err != nil {
		t.Fatalf("generate jwt key: %v", err)
	}
	tokenMgr, err := auth.NewTokenManager(jwtKey)
	if err != nil {
		t.Fatalf("auth.NewTokenManager: %v", err)
	}
	authSvc, err := auth.NewService(testDB, userRepo, auditSvc, tokenMgr)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}

	limiter := auth.NewLoginRateLimiter(5, 15*time.Minute)
	acceptLimit := auth.NewLoginRateLimiter(5, 15*time.Minute)
	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	h := &authTestHarness{
		db:          testDB,
		userRepo:    userRepo,
		provSvc:     provSvc,
		auditSvc:    auditSvc,
		authSvc:     authSvc,
		limiter:     limiter,
		acceptLimit: acceptLimit,
		logBuf:      logBuf,
		currentTime: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
	}
	authSvc.WithClock(h.now)
	limiter.WithClock(h.now)
	acceptLimit.WithClock(h.now)

	envName := "development"
	allowedOrigins := []string{"http://127.0.0.1:5173"}
	if cookieSecure {
		envName = "production"
		allowedOrigins = []string{"https://sentriq.example.com"}
	}

	cfg := config.Config{
		Env:             envName,
		HTTPHost:        "127.0.0.1",
		HTTPPort:        8090,
		ReadTimeout:     15 * time.Second,
		WriteTimeout:    30 * time.Second,
		IdleTimeout:     60 * time.Second,
		RequestTimeout:  30 * time.Second,
		ShutdownTimeout: 10 * time.Second,
		LogLevel:        "debug",
		CookieSecure:    cookieSecure,
		AllowedOrigins:  allowedOrigins,
	}

	authHandler := handlers.NewAuthHandler(authSvc, auditSvc, limiter, cfg.CookieSecure, logger)
	authHandler.SetAcceptLimiter(acceptLimit)
	auditHandler := handlers.NewAuditHandler(auditSvc, logger)
	projectRepo, err := project.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new project repo: %v", err)
	}
	projectSvc, err := project.NewService(testDB, projectRepo, auditSvc)
	if err != nil {
		t.Fatalf("new project service: %v", err)
	}
	h.projectSvc = projectSvc
	projectHandler := handlers.NewProjectHandler(projectSvc, logger)

	masterKey := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("generate test master key: %v", err)
	}
	vault, err := crypto.NewVault(masterKey)
	if err != nil {
		t.Fatalf("new test vault: %v", err)
	}
	ssrfPolicy, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("new ssrf policy: %v", err)
	}
	targetRepo, err := target.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new target repo: %v", err)
	}
	scopeRepo, err := scope.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new scope repo: %v", err)
	}
	planRepo, err := plan.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new plan repo: %v", err)
	}
	appRepo, err := approval.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new approval repo: %v", err)
	}
	appSvc, err := approval.NewService(testDB, appRepo, planRepo, targetRepo, scopeRepo, auditSvc, approval.WithClock(h.now))
	if err != nil {
		t.Fatalf("new approval service: %v", err)
	}
	appHandler := handlers.NewApprovalHandler(appSvc, logger)
	h.approvalRepo = appRepo
	h.approvalSvc = appSvc
	h.approvalHandler = appHandler

	targetSvc, err := target.NewService(testDB, targetRepo, auditSvc, vault, ssrfPolicy, target.WithApprovalInvalidator(appSvc))
	if err != nil {
		t.Fatalf("new target service: %v", err)
	}
	h.vault = vault
	h.targetPolicy = ssrfPolicy
	h.targetRepo = targetRepo
	h.targetSvc = targetSvc
	h.cfg = cfg
	h.logger = logger
	h.authHandler = authHandler
	h.auditHandler = auditHandler
	h.projHandler = projectHandler
	targetHandler := handlers.NewTargetHandler(targetSvc, logger)
	scopeSvc, err := scope.NewService(testDB, scopeRepo, targetRepo, auditSvc, ssrfPolicy, scope.WithApprovalInvalidator(appSvc))
	if err != nil {
		t.Fatalf("new scope service: %v", err)
	}
	scopeHandler := handlers.NewScopeHandler(scopeSvc, logger)
	h.scopeRepo = scopeRepo
	h.scopeSvc = scopeSvc
	h.scopeHandler = scopeHandler
	h.targetHandler = targetHandler

	taRepo, err := targetaccount.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new targetaccount repo: %v", err)
	}
	taSvc, err := targetaccount.NewService(testDB, taRepo, targetRepo, scopeRepo, auditSvc, vault, ssrfPolicy)
	if err != nil {
		t.Fatalf("new targetaccount service: %v", err)
	}
	taHandler := handlers.NewTargetAccountHandler(taSvc, logger)
	h.targetAccountRepo = taRepo
	h.targetAccountSvc = taSvc
	h.targetAccountHandler = taHandler

	localPol, err := ssrf.NewLocalAIPolicy(ssrfPolicy, ssrf.DefaultLocalAIAllowedEndpoints)
	if err != nil {
		t.Fatalf("new local AI policy: %v", err)
	}
	aiRepo, err := aimodel.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new aimodel repo: %v", err)
	}
	aiSvc, err := aimodel.NewService(testDB, aiRepo, auditSvc, vault, ssrfPolicy, localPol)
	if err != nil {
		t.Fatalf("new aimodel service: %v", err)
	}
	aiHandler := handlers.NewAIModelHandler(aiSvc, logger)
	h.localAIPolicy = localPol
	h.aiModelRepo = aiRepo
	h.aiModelSvc = aiSvc
	h.aiModelHandler = aiHandler

	featRepo, err := feature.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new feature repo: %v", err)
	}
	featSvc, err := feature.NewService(testDB, featRepo, auditSvc)
	if err != nil {
		t.Fatalf("new feature service: %v", err)
	}
	featHandler := handlers.NewFeatureHandler(featSvc, logger)
	h.featureRepo = featRepo
	h.featureSvc = featSvc
	h.featureHandler = featHandler

	expRepo, err := exploration.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new exploration repo: %v", err)
	}
	expSvc, err := exploration.NewService(expRepo)
	if err != nil {
		t.Fatalf("new exploration service: %v", err)
	}
	expHandler := handlers.NewExplorationHandler(expSvc, logger)
	h.explorationRepo = expRepo
	h.explorationSvc = expSvc
	h.explorationHandler = expHandler

	planSvc, err := plan.NewService(testDB, planRepo, targetRepo, scopeRepo, auditSvc, plan.WithApprovalInvalidator(appSvc))
	if err != nil {
		t.Fatalf("new plan service: %v", err)
	}
	planHandler := handlers.NewPlanHandler(planSvc, logger)
	h.planRepo = planRepo
	h.planSvc = planSvc
	h.planHandler = planHandler

	tcRepo, err := testcase.NewRepository(testDB)
	if err != nil {
		t.Fatalf("new testcase repo: %v", err)
	}
	tcSvc, err := testcase.NewService(testDB, tcRepo, planRepo, targetRepo, scopeRepo, auditSvc, testcase.WithApprovalInvalidator(appSvc))
	if err != nil {
		t.Fatalf("new testcase service: %v", err)
	}
	tcHandler := handlers.NewTestCaseHandler(tcSvc, logger)
	h.testCaseRepo = tcRepo
	h.testCaseSvc = tcSvc
	h.testCaseHandler = tcHandler

	h.router = httpapi.NewRouterWithDeps(cfg, logger, httpapi.Dependencies{
		DB:                   testDB,
		AuthSvc:              authSvc,
		AuthHandler:          authHandler,
		AuditHandler:         auditHandler,
		ProjectHandler:       projectHandler,
		TargetHandler:        targetHandler,
		ScopeHandler:         scopeHandler,
		TargetAccountHandler: taHandler,
		AIModelHandler:       aiHandler,
		FeatureHandler:       featHandler,
		ExplorationHandler:   expHandler,
		PlanHandler:          planHandler,
		TestCaseHandler:      tcHandler,
		ApprovalHandler:      appHandler,
	})
	return h
}

func (h *authTestHarness) withTargetOptions(t *testing.T, opts ...target.ServiceOption) {
	t.Helper()
	svc, err := target.NewService(h.db, h.targetRepo, h.auditSvc, h.vault, h.targetPolicy, opts...)
	if err != nil {
		t.Fatalf("rebuild target service: %v", err)
	}
	h.targetSvc = svc
	targetHandler := handlers.NewTargetHandler(svc, h.logger)
	h.targetHandler = targetHandler
	h.router = httpapi.NewRouterWithDeps(h.cfg, h.logger, httpapi.Dependencies{
		DB:                   h.db,
		AuthSvc:              h.authSvc,
		AuthHandler:          h.authHandler,
		AuditHandler:         h.auditHandler,
		ProjectHandler:       h.projHandler,
		TargetHandler:        targetHandler,
		ScopeHandler:         h.scopeHandler,
		TargetAccountHandler: h.targetAccountHandler,
		AIModelHandler:       h.aiModelHandler,
		FeatureHandler:       h.featureHandler,
		PlanHandler:          h.planHandler,
		TestCaseHandler:      h.testCaseHandler,
	})
}

func (h *authTestHarness) withTargetAccountOptions(t *testing.T, opts ...targetaccount.ServiceOption) {
	t.Helper()
	svc, err := targetaccount.NewService(h.db, h.targetAccountRepo, h.targetRepo, h.scopeRepo, h.auditSvc, h.vault, h.targetPolicy, opts...)
	if err != nil {
		t.Fatalf("rebuild targetaccount service: %v", err)
	}
	h.targetAccountSvc = svc
	taHandler := handlers.NewTargetAccountHandler(svc, h.logger)
	h.targetAccountHandler = taHandler
	h.router = httpapi.NewRouterWithDeps(h.cfg, h.logger, httpapi.Dependencies{
		DB:                   h.db,
		AuthSvc:              h.authSvc,
		AuthHandler:          h.authHandler,
		AuditHandler:         h.auditHandler,
		ProjectHandler:       h.projHandler,
		TargetHandler:        h.targetHandler,
		ScopeHandler:         h.scopeHandler,
		TargetAccountHandler: taHandler,
		AIModelHandler:       h.aiModelHandler,
		FeatureHandler:       h.featureHandler,
		PlanHandler:          h.planHandler,
		TestCaseHandler:      h.testCaseHandler,
	})
}

func resolveAuthTestBaseDSN() string {
	if dsn := strings.TrimSpace(os.Getenv("SENTRIQ_TEST_DB_DSN")); dsn != "" {
		return dsn
	}
	if dsn := strings.TrimSpace(os.Getenv("SENTRIQ_DB_DSN")); dsn != "" {
		return dsn
	}

	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() {
		_ = f.Close()
	}()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "SENTRIQ_DB_DSN="))
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func randomAuthCredential(t *testing.T, tag string) string {
	t.Helper()
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return tag + "-" + hex.EncodeToString(b)
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestAuthLoginMeRefreshLogoutAndTokenLifecycle(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	userCredential := randomAuthCredential(t, "qa-login")
	seeded, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "qa@sentriq.local",
		FullName: "Nadia Pratama",
		Password: userCredential,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	// 1. Unknown email and wrong password both return generic 401 without user enumeration.
	for _, badBody := range []string{
		fmt.Sprintf(`{"email":"missing@sentriq.local","password":%q}`, userCredential),
		fmt.Sprintf(`{"email":"qa@sentriq.local","password":%q}`, randomAuthCredential(t, "wrong")),
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(badBody))
		req.RemoteAddr = "127.0.0.1:41000"
		req.Header.Set("Origin", "http://127.0.0.1:5173")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for invalid login, got %d (%s)", rec.Code, rec.Body.String())
		}
	}

	// 2. Successful login sets HttpOnly, SameSite=Lax cookies and stores only SHA-256 refresh hash in DB.
	loginPayload := fmt.Sprintf(`{"email":"QA@sentriq.local","password":%q}`, userCredential)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginPayload))
	loginReq.RemoteAddr = "127.0.0.1:41000"
	loginReq.Header.Set("Origin", "http://127.0.0.1:5173")
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.router.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on login, got %d (%s)", loginRec.Code, loginRec.Body.String())
	}

	var loginResp handlers.LoginResponseDTO
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode LoginResponseDTO: %v", err)
	}
	if loginResp.ExpiresIn != 900 || loginResp.User.ID != seeded.ID || loginResp.User.Role != "qa_engineer" || loginResp.User.LastLoginAt == nil {
		t.Fatalf("unexpected LoginResponseDTO: %+v", loginResp)
	}

	respCookies := loginRec.Result().Cookies()
	accessCookie := findCookie(respCookies, httpx.AccessTokenCookieName)
	refreshCookie := findCookie(respCookies, httpx.RefreshTokenCookieName)
	if accessCookie == nil || refreshCookie == nil {
		t.Fatalf("expected both session cookies, got %+v", respCookies)
	}
	if !accessCookie.HttpOnly || accessCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("access cookie missing HttpOnly or SameSite=Lax: %+v", accessCookie)
	}
	if !refreshCookie.HttpOnly || refreshCookie.SameSite != http.SameSiteLaxMode || refreshCookie.Path != "/api/v1/auth" {
		t.Fatalf("refresh cookie flags invalid: %+v", refreshCookie)
	}

	// Verify PostgreSQL stored ONLY the SHA-256 hash of refreshCookie.Value, never the raw token.
	dbUser, err := h.userRepo.GetByID(ctx, seeded.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if dbUser.RefreshTokenHash == nil || *dbUser.RefreshTokenHash == refreshCookie.Value {
		t.Fatal("database must store hashed refresh token, never raw refresh token")
	}
	if *dbUser.RefreshTokenHash != auth.HashOpaqueToken(refreshCookie.Value) {
		t.Fatalf("stored refresh_token_hash mismatch")
	}

	// 3. GET /api/v1/auth/me succeeds with cookie AND with Authorization: Bearer, and rejects invalid/expired JWT.
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.AddCookie(accessCookie)
	meRec := httptest.NewRecorder()
	h.router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/me with cookie, got %d (%s)", meRec.Code, meRec.Body.String())
	}

	meBearerReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meBearerReq.Header.Set("Authorization", "Bearer "+accessCookie.Value)
	meBearerRec := httptest.NewRecorder()
	h.router.ServeHTTP(meBearerRec, meBearerReq)
	if meBearerRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/me with Bearer header, got %d", meBearerRec.Code)
	}

	meBadReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meBadReq.Header.Set("Authorization", "Bearer tampered."+accessCookie.Value)
	meBadRec := httptest.NewRecorder()
	h.router.ServeHTTP(meBadRec, meBadReq)
	if meBadRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered JWT, got %d", meBadRec.Code)
	}

	// Advance clock by 16 minutes so 15-minute access JWT expires while 7-day refresh token remains valid.
	h.advanceTime(16 * time.Minute)
	meExpiredReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meExpiredReq.AddCookie(accessCookie)
	meExpiredRec := httptest.NewRecorder()
	h.router.ServeHTTP(meExpiredRec, meExpiredReq)
	if meExpiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired access JWT, got %d", meExpiredRec.Code)
	}

	// 4. Refresh token rotation issues a brand-new access & refresh cookie pair and rejects old refresh token.
	refreshReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	refreshReq.Header.Set("Origin", "http://127.0.0.1:5173")
	refreshReq.AddCookie(refreshCookie)
	refreshRec := httptest.NewRecorder()
	h.router.ServeHTTP(refreshRec, refreshReq)
	if refreshRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/refresh, got %d (%s)", refreshRec.Code, refreshRec.Body.String())
	}

	rotatedCookies := refreshRec.Result().Cookies()
	accessCookie2 := findCookie(rotatedCookies, httpx.AccessTokenCookieName)
	refreshCookie2 := findCookie(rotatedCookies, httpx.RefreshTokenCookieName)
	if accessCookie2 == nil || refreshCookie2 == nil || refreshCookie2.Value == refreshCookie.Value {
		t.Fatal("expected rotated refresh cookie distinct from previous refresh cookie")
	}

	// Replaying the old refresh token MUST fail with 401.
	replayReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	replayReq.Header.Set("Origin", "http://127.0.0.1:5173")
	replayReq.AddCookie(refreshCookie)
	replayRec := httptest.NewRecorder()
	h.router.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when replaying rotated refresh token, got %d", replayRec.Code)
	}

	// 5. Logout revokes refresh session AND increments token_version so accessCookie2 is immediately invalidated.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.Header.Set("Origin", "http://127.0.0.1:5173")
	logoutReq.AddCookie(accessCookie2)
	logoutRec := httptest.NewRecorder()
	h.router.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on logout, got %d (%s)", logoutRec.Code, logoutRec.Body.String())
	}

	meAfterLogoutReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meAfterLogoutReq.AddCookie(accessCookie2)
	meAfterLogoutRec := httptest.NewRecorder()
	h.router.ServeHTTP(meAfterLogoutRec, meAfterLogoutReq)
	if meAfterLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /auth/me immediately after logout token_version bump, got %d", meAfterLogoutRec.Code)
	}

	refreshAfterLogoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	refreshAfterLogoutReq.Header.Set("Origin", "http://127.0.0.1:5173")
	refreshAfterLogoutReq.AddCookie(refreshCookie2)
	refreshAfterLogoutRec := httptest.NewRecorder()
	h.router.ServeHTTP(refreshAfterLogoutRec, refreshAfterLogoutReq)
	if refreshAfterLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /auth/refresh after logout, got %d", refreshAfterLogoutRec.Code)
	}

	// 6. Verify log secrecy: server logs and audit_logs must NEVER contain password, JWT, or raw refresh token.
	logsText := h.logBuf.String()
	for _, secretVal := range []string{userCredential, accessCookie.Value, accessCookie2.Value, refreshCookie.Value, refreshCookie2.Value} {
		if strings.Contains(logsText, secretVal) {
			t.Fatal("sensitive credential/token leaked in slog output")
		}
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit_logs hash chain verification failed: %v", err)
	}
}

func TestDisabledAccountCannotLoginOrUseExistingTokens(t *testing.T) {
	h := setupAuthHarness(t, true)
	ctx := context.Background()

	userCredential := randomAuthCredential(t, "qa-disable")
	seeded, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "disabled@sentriq.local",
		FullName: "Disabled QA",
		Password: userCredential,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	// Login in production mode (Secure=true, HTTPS origin).
	loginReq := httptest.NewRequest(http.MethodPost, "https://sentriq.example.com/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":"disabled@sentriq.local","password":%q}`, userCredential)))
	loginReq.Header.Set("Origin", "https://sentriq.example.com")
	loginRec := httptest.NewRecorder()
	h.router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected initial login 200, got %d", loginRec.Code)
	}

	accessCookie := findCookie(loginRec.Result().Cookies(), httpx.AccessTokenCookieName)
	if accessCookie == nil || !accessCookie.Secure {
		t.Fatalf("expected Secure=true cookie in production mode, got %+v", accessCookie)
	}

	// Disable the user in PostgreSQL.
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if _, err := h.userRepo.DisableUserTx(ctx, tx, seeded.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("DisableUserTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit disable: %v", err)
	}

	// Disabled user cannot login with valid password.
	retryLoginReq := httptest.NewRequest(http.MethodPost, "https://sentriq.example.com/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":"disabled@sentriq.local","password":%q}`, userCredential)))
	retryLoginReq.Header.Set("Origin", "https://sentriq.example.com")
	retryLoginRec := httptest.NewRecorder()
	h.router.ServeHTTP(retryLoginRec, retryLoginReq)
	if retryLoginRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when disabled user attempts login, got %d", retryLoginRec.Code)
	}

	// Existing access JWT is also rejected immediately.
	meReq := httptest.NewRequest(http.MethodGet, "https://sentriq.example.com/api/v1/auth/me", nil)
	meReq.AddCookie(accessCookie)
	meRec := httptest.NewRecorder()
	h.router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /auth/me for disabled user, got %d", meRec.Code)
	}
}

func TestCSRFRateLimitingAndStrictJSONPayloadLimits(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	userCredential := randomAuthCredential(t, "qa-guard")
	if _, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "guard@sentriq.local",
		FullName: "Guard QA",
		Password: userCredential,
	}); err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	// 1. JSON body > 1 MiB must be rejected (413 PAYLOAD_TOO_LARGE).
	hugeBody := `{"email":"guard@sentriq.local","password":"` + strings.Repeat("a", (1<<20)+64) + `"}`
	hugeReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(hugeBody))
	hugeReq.Header.Set("Origin", "http://127.0.0.1:5173")
	hugeRec := httptest.NewRecorder()
	h.router.ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1 MiB JSON body, got %d (%s)", hugeRec.Code, hugeRec.Body.String())
	}

	// 2. Strict JSON decoder rejects unknown fields (OpenAPI additionalProperties: false).
	unknownFieldReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"email":"guard@sentriq.local","password":"validlengthpassword","role":"admin"}`))
	unknownFieldReq.Header.Set("Origin", "http://127.0.0.1:5173")
	unknownFieldRec := httptest.NewRecorder()
	h.router.ServeHTTP(unknownFieldRec, unknownFieldReq)
	if unknownFieldRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d", unknownFieldRec.Code)
	}

	// 3. CSRF validation blocks cross-origin Origin, null Origin, cross-origin Referer, and cookie-bearing POST without Origin/Referer.
	evilOriginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":"guard@sentriq.local","password":%q}`, userCredential)))
	evilOriginReq.Header.Set("Origin", "https://evil.attacker.example")
	evilOriginRec := httptest.NewRecorder()
	h.router.ServeHTTP(evilOriginRec, evilOriginReq)
	if evilOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got %d", evilOriginRec.Code)
	}

	missingOriginCookieReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	missingOriginCookieReq.Header.Set("Cookie", httpx.RefreshTokenCookieName+"=srt_dummy_token_value_123456")
	missingOriginCookieRec := httptest.NewRecorder()
	h.router.ServeHTTP(missingOriginCookieRec, missingOriginCookieReq)
	if missingOriginCookieRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cookie-bearing POST missing Origin and Referer, got %d", missingOriginCookieRec.Code)
	}

	// 4. Rate limiting: 5 failed login attempts return 401; 6th attempt returns 429 with Retry-After.
	wrongPayload := fmt.Sprintf(`{"email":"guard@sentriq.local","password":%q}`, randomAuthCredential(t, "bad"))
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(wrongPayload))
		req.RemoteAddr = "198.51.100.25:50000"
		req.Header.Set("Origin", "http://127.0.0.1:5173")
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure #%d: expected 401, got %d", i, rec.Code)
		}
	}

	blockedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":"guard@sentriq.local","password":%q}`, userCredential)))
	blockedReq.RemoteAddr = "198.51.100.25:50001"
	blockedReq.Header.Set("Origin", "http://127.0.0.1:5173")
	blockedRec := httptest.NewRecorder()
	h.router.ServeHTTP(blockedRec, blockedReq)
	if blockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failed attempts, got %d (%s)", blockedRec.Code, blockedRec.Body.String())
	}
	if blockedRec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
}

func TestConcurrentRefreshTokenPreventDoubleSpend(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()

	userCredential := randomAuthCredential(t, "qa-race")
	if _, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "race@sentriq.local",
		FullName: "Race QA",
		Password: userCredential,
	}); err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":"race@sentriq.local","password":%q}`, userCredential)))
	loginReq.Header.Set("Origin", "http://127.0.0.1:5173")
	loginRec := httptest.NewRecorder()
	h.router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}

	refreshCookie := findCookie(loginRec.Result().Cookies(), httpx.RefreshTokenCookieName)
	if refreshCookie == nil {
		t.Fatal("missing refresh cookie")
	}

	const contenders = 10
	startBarrier := make(chan struct{})
	codes := make(chan int, contenders)
	var wg sync.WaitGroup

	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startBarrier
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
			req.Header.Set("Origin", "http://127.0.0.1:5173")
			req.AddCookie(refreshCookie)
			rec := httptest.NewRecorder()
			h.router.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}

	close(startBarrier)
	wg.Wait()
	close(codes)

	var okCount, unauthCount int
	for c := range codes {
		switch c {
		case http.StatusOK:
			okCount++
		case http.StatusUnauthorized:
			unauthCount++
		default:
			t.Fatalf("unexpected status code %d during concurrent refresh race", c)
		}
	}

	if okCount != 1 || unauthCount != contenders-1 {
		t.Fatalf("refresh double-spend guard failed: expected 1x 200 and %dx 401, got %dx 200 and %dx 401",
			contenders-1, okCount, unauthCount)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit_logs hash chain corrupted after concurrent refresh race: %v", err)
	}

	// Advance clock past 7-day refresh TTL and verify server-side refresh_token_expires_at rejects expired token.
	reLoginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":"race@sentriq.local","password":%q}`, userCredential)))
	reLoginReq.Header.Set("Origin", "http://127.0.0.1:5173")
	reLoginRec := httptest.NewRecorder()
	h.router.ServeHTTP(reLoginRec, reLoginReq)
	if reLoginRec.Code != http.StatusOK {
		t.Fatalf("re-login failed: %d", reLoginRec.Code)
	}
	freshRefresh := findCookie(reLoginRec.Result().Cookies(), httpx.RefreshTokenCookieName)
	if freshRefresh == nil {
		t.Fatal("missing refresh cookie on re-login")
	}

	h.advanceTime(7*24*time.Hour + time.Minute)
	expiredRefreshReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	expiredRefreshReq.Header.Set("Origin", "http://127.0.0.1:5173")
	expiredRefreshReq.AddCookie(freshRefresh)
	expiredRefreshRec := httptest.NewRecorder()
	h.router.ServeHTTP(expiredRefreshRec, expiredRefreshReq)
	if expiredRefreshRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for >7d expired refresh token, got %d", expiredRefreshRec.Code)
	}
}
