package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/config"
)

func testConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.LoadFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}
	return cfg
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestHealthzReturnsOKAndNoSensitiveData(t *testing.T) {
	t.Setenv("SENTRIQ_MASTER_KEY", "super-secret-test-key")
	t.Setenv("SENTRIQ_DB_DSN", "postgres://user:pass@localhost:5433/sentriq")

	router := NewRouter(testConfig(t), testLogger())
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected application/json Content-Type, got %q", ct)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("expected non-empty X-Request-ID header")
	}

	bodyStr := rec.Body.String()
	for _, forbidden := range []string{
		"SENTRIQ_",
		"super-secret-test-key",
		"postgres://",
		"password",
		"secret",
		"token",
		"dsn",
	} {
		if strings.Contains(strings.ToLower(bodyStr), strings.ToLower(forbidden)) {
			t.Fatalf("healthz leaked sensitive marker %q in body: %s", forbidden, bodyStr)
		}
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode healthz JSON: %v", err)
	}
	if resp.Status != "ok" || resp.Service != "sentriq-control-plane" || resp.Version == "" {
		t.Fatalf("unexpected healthz payload: %+v", resp)
	}
	if _, err := time.Parse(time.RFC3339, resp.Timestamp); err != nil {
		t.Fatalf("invalid RFC3339 timestamp %q: %v", resp.Timestamp, err)
	}
}

func TestAPIV1RouterBoundaryWithoutFakeEndpoints(t *testing.T) {
	router := NewRouter(testConfig(t), testLogger())

	// /api/v1/healthz must NOT exist (health check lives at root /healthz).
	for _, path := range []string{"/api/v1/healthz", "/api/v1/projects", "/api/v1"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %s: expected 404 (no fake business endpoints), got %d", path, rec.Code)
		}

		var errResp ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatalf("path %s: expected JSON ErrorResponse, got %v (%s)", path, err, rec.Body.String())
		}
		if errResp.Error.Code != "RESOURCE_NOT_FOUND" || errResp.Error.RequestID == "" {
			t.Fatalf("path %s: unexpected error envelope: %+v", path, errResp)
		}
	}

	// Method not allowed on /healthz returns structured JSON 405.
	req := httptest.NewRequest(http.MethodPost, "/healthz", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed, got %d", rec.Code)
	}
}

func TestPanicRecoveryReturnsStructuredError(t *testing.T) {
	router := NewRouter(testConfig(t), testLogger())
	router.Get("/panic-probe", func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})

	req := httptest.NewRequest(http.MethodGet, "/panic-probe", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", rec.Code)
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("expected JSON error response after panic: %v", err)
	}
	if errResp.Error.Code != "INTERNAL_ERROR" {
		t.Fatalf("expected INTERNAL_ERROR, got %s", errResp.Error.Code)
	}
}

func TestServerGracefulShutdown(t *testing.T) {
	cfg := testConfig(t)
	cfg.ShutdownTimeout = 2 * time.Second

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}

	srv := NewServer(cfg, testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyAddr := make(chan string, 1)
	runDone := make(chan error, 1)
	go func() {
		runDone <- srv.RunWithListener(ctx, ln, readyAddr)
	}()

	var addr string
	select {
	case addr = <-readyAddr:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not start listening within timeout")
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz over TCP failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 from live server, got %d", resp.StatusCode)
	}

	// Trigger graceful shutdown and ensure RunWithListener returns cleanly.
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("expected clean graceful shutdown (nil), got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down cleanly within timeout")
	}
}
