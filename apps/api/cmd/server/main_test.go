package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
)

var safeCmdTestDBName = regexp.MustCompile(`^sentriq_it_cmd_[0-9a-f]{12}$`)

func resolveCmdTestBaseDSN() string {
	for _, key := range []string{"SENTRIQ_TEST_DB_DSN", "SENTRIQ_DB_DSN"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimPrefix(line, "SENTRIQ_DB_DSN=")
			return strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return ""
}

func setupIsolatedCmdTestDSN(t *testing.T) string {
	t.Helper()

	baseDSN := resolveCmdTestBaseDSN()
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
	tempDB := "sentriq_it_cmd_" + hex.EncodeToString(randBytes)
	if !safeCmdTestDBName.MatchString(tempDB) {
		_ = adminDB.Close()
		t.Fatalf("invalid generated DB name %q", tempDB)
	}
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+tempDB); err != nil {
		_ = adminDB.Close()
		t.Fatalf("CREATE DATABASE %s: %v", tempDB, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+tempDB+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("parse baseDSN: %v", err)
	}
	parsed.Path = "/" + tempDB
	isolatedDSN := parsed.String()

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+tempDB+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	if err := database.RunMigration(ctx, isolatedDSN, database.CommandUp); err != nil {
		t.Fatalf("RunMigration up: %v", err)
	}
	return isolatedDSN
}

func TestControlPlaneStartupLifecycleSchedulerAndGracefulShutdown(t *testing.T) {
	isolatedDSN := setupIsolatedCmdTestDSN(t)

	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	masterB64 := base64.StdEncoding.EncodeToString(masterRaw)
	jwtRaw := make([]byte, 32)
	if _, err := rand.Read(jwtRaw); err != nil {
		t.Fatalf("rand jwtKey: %v", err)
	}

	envMap := map[string]string{
		"SENTRIQ_ENV":                         "development",
		"SENTRIQ_HTTP_HOST":                   "127.0.0.1",
		"SENTRIQ_HTTP_PORT":                   "8090",
		"SENTRIQ_DB_DSN":                      isolatedDSN,
		"SENTRIQ_JWT_SECRET":                  hex.EncodeToString(jwtRaw),
		"SENTRIQ_MASTER_KEY":                  masterB64,
		"SENTRIQ_SECRET_STAGING_DIR":          t.TempDir(),
		"SENTRIQ_EVIDENCE_STORAGE_DIR":        t.TempDir(),
		"SENTRIQ_APPROVAL_SWEEP_INTERVAL":     "500ms",
		"SENTRIQ_STALE_REAP_INTERVAL":         "500ms",
		"SENTRIQ_ORPHAN_SECRET_REAP_INTERVAL": "500ms",
		"SENTRIQ_STALE_HEARTBEAT_TIMEOUT":     "45s",
		"SENTRIQ_STALE_STARTUP_GRACE":         "60s",
		"SENTRIQ_SHUTDOWN_TIMEOUT":            "3s",
	}

	cfg, err := config.LoadFromEnv(func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("config.LoadFromEnv: %v", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}

	baseGoroutines := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyAddr := make(chan string, 1)
	runErrCh := make(chan error, 1)
	var getStats func() execution.SchedulerStats
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	go func() {
		runErrCh <- runControlPlane(ctx, cfg, logger, ln, readyAddr, &getStats)
	}()

	var listenAddr string
	select {
	case listenAddr = <-readyAddr:
	case err := <-runErrCh:
		t.Fatalf("runControlPlane exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for control plane HTTP listener")
	}

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 2 * time.Second, Transport: tr}
	healthResp, err := client.Get("http://" + listenAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_, _ = io.Copy(io.Discard, healthResp.Body)
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", healthResp.StatusCode)
	}

	// Verify E4-T04-E /api/v1/executions route is mounted (returns 401 UNAUTHENTICATED, not 404).
	execListResp, err := client.Get("http://" + listenAddr + "/api/v1/executions")
	if err != nil {
		t.Fatalf("GET /api/v1/executions: %v", err)
	}
	_, _ = io.Copy(io.Discard, execListResp.Body)
	_ = execListResp.Body.Close()
	if execListResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/v1/executions status = %d, want 401", execListResp.StatusCode)
	}

	// Verify E4-T04-F evidence download and worker ingestion routes are mounted (401, not 404).
	evDownloadResp, err := client.Get("http://" + listenAddr + "/api/v1/evidence/11111111-1111-4111-8111-111111111111/download")
	if err != nil {
		t.Fatalf("GET /api/v1/evidence/.../download: %v", err)
	}
	_, _ = io.Copy(io.Discard, evDownloadResp.Body)
	_ = evDownloadResp.Body.Close()
	if evDownloadResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated evidence download status = %d, want 401", evDownloadResp.StatusCode)
	}

	workerIngestResp, err := client.Post("http://"+listenAddr+"/api/v1/internal/executions/11111111-1111-4111-8111-111111111111/result", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST /api/v1/internal/executions/.../result: %v", err)
	}
	_, _ = io.Copy(io.Discard, workerIngestResp.Body)
	_ = workerIngestResp.Body.Close()
	if workerIngestResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated worker ingest status = %d, want 401", workerIngestResp.StatusCode)
	}
	client.CloseIdleConnections()

	// Wait until all 3 background lifecycle schedulers have executed at least 1 tick.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if getStats != nil {
			st := getStats()
			if st.ApprovalSweepRuns >= 1 && st.StaleReapRuns >= 1 && st.OrphanReapRuns >= 1 {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if getStats == nil {
		t.Fatal("expected scheduler stats hook to be populated")
	}
	st := getStats()
	if st.ApprovalSweepRuns < 1 || st.StaleReapRuns < 1 || st.OrphanReapRuns < 1 {
		t.Fatalf("expected all 3 schedulers to tick cleanly, got %+v", st)
	}

	// Trigger graceful shutdown and ensure HTTP server + all 3 scheduler goroutines stop cleanly.
	cancel()
	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("runControlPlane graceful shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for control plane graceful shutdown")
	}

	runtime.Gosched()
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+3 {
		t.Fatalf("goroutine leak after control plane shutdown: before=%d after=%d", baseGoroutines, after)
	}
}

func TestConfigRejectsAllowNonTmpfsSecretsInProduction(t *testing.T) {
	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	envMap := map[string]string{
		"SENTRIQ_ENV":                     "production",
		"SENTRIQ_COOKIE_SECURE":           "true",
		"SENTRIQ_ALLOWED_ORIGINS":         "https://sentriq.example.com",
		"SENTRIQ_ALLOW_NON_TMPFS_SECRETS": "true",
		"SENTRIQ_MASTER_KEY":              base64.StdEncoding.EncodeToString(masterRaw),
	}
	if _, err := config.LoadFromEnv(func(k string) string { return envMap[k] }); err == nil {
		t.Fatal("expected production SENTRIQ_ALLOW_NON_TMPFS_SECRETS=true to fail closed")
	}
}

func TestControlPlaneWithExecutionManagerEnabledGracefulShutdown(t *testing.T) {
	isolatedDSN := setupIsolatedCmdTestDSN(t)

	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	jwtRaw := make([]byte, 32)
	if _, err := rand.Read(jwtRaw); err != nil {
		t.Fatalf("rand jwtKey: %v", err)
	}
	envMap := map[string]string{
		"SENTRIQ_ENV":                         "development",
		"SENTRIQ_HTTP_HOST":                   "127.0.0.1",
		"SENTRIQ_HTTP_PORT":                   "8090",
		"SENTRIQ_DB_DSN":                      isolatedDSN,
		"SENTRIQ_JWT_SECRET":                  hex.EncodeToString(jwtRaw),
		"SENTRIQ_MASTER_KEY":                  base64.StdEncoding.EncodeToString(masterRaw),
		"SENTRIQ_SECRET_STAGING_DIR":          t.TempDir(),
		"SENTRIQ_EVIDENCE_STORAGE_DIR":        t.TempDir(),
		"SENTRIQ_EXECUTION_MANAGER_ENABLED":   "true",
		"SENTRIQ_EXECUTION_WORK_DIR":          t.TempDir(),
		"SENTRIQ_EXECUTION_POLL_INTERVAL":     "250ms",
		"SENTRIQ_APPROVAL_SWEEP_INTERVAL":     "500ms",
		"SENTRIQ_STALE_REAP_INTERVAL":         "500ms",
		"SENTRIQ_ORPHAN_SECRET_REAP_INTERVAL": "500ms",
		"SENTRIQ_SHUTDOWN_TIMEOUT":            "3s",
	}
	cfg, err := config.LoadFromEnv(func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("config.LoadFromEnv: %v", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyAddr := make(chan string, 1)
	runErrCh := make(chan error, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() {
		runErrCh <- runControlPlane(ctx, cfg, logger, ln, readyAddr, nil)
	}()

	select {
	case <-readyAddr:
	case err := <-runErrCh:
		t.Fatalf("runControlPlane with ExecutionManager failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for control plane ready")
	}

	time.Sleep(350 * time.Millisecond)
	cancel()
	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("graceful shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with ExecutionManager")
	}
}

func TestControlPlaneDoubleManagerLockRejectedAndRecoversAfterShutdown(t *testing.T) {
	isolatedDSN := setupIsolatedCmdTestDSN(t)
	masterRaw := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(masterRaw)
	jwtRaw := make([]byte, 32)
	_, _ = rand.Read(jwtRaw)
	envMap := map[string]string{
		"SENTRIQ_ENV":                         "development",
		"SENTRIQ_HTTP_HOST":                   "127.0.0.1",
		"SENTRIQ_HTTP_PORT":                   "8090",
		"SENTRIQ_DB_DSN":                      isolatedDSN,
		"SENTRIQ_JWT_SECRET":                  hex.EncodeToString(jwtRaw),
		"SENTRIQ_MASTER_KEY":                  base64.StdEncoding.EncodeToString(masterRaw),
		"SENTRIQ_SECRET_STAGING_DIR":          t.TempDir(),
		"SENTRIQ_EVIDENCE_STORAGE_DIR":        t.TempDir(),
		"SENTRIQ_EXECUTION_MANAGER_ENABLED":   "true",
		"SENTRIQ_EXECUTION_WORK_DIR":          t.TempDir(),
		"SENTRIQ_EXECUTION_POLL_INTERVAL":     "250ms",
		"SENTRIQ_APPROVAL_SWEEP_INTERVAL":     "500ms",
		"SENTRIQ_STALE_REAP_INTERVAL":         "500ms",
		"SENTRIQ_ORPHAN_SECRET_REAP_INTERVAL": "500ms",
		"SENTRIQ_SHUTDOWN_TIMEOUT":            "3s",
	}
	cfg, err := config.LoadFromEnv(func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("config.LoadFromEnv: %v", err)
	}
	var lc net.ListenConfig
	ln1, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen1: %v", err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	ready1 := make(chan string, 1)
	err1 := make(chan error, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() { err1 <- runControlPlane(ctx1, cfg, logger, ln1, ready1, nil) }()
	select {
	case <-ready1:
	case e := <-err1:
		t.Fatalf("instance 1 failed: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("instance 1 ready timeout")
	}

	// Second control plane instance on the SAME DB scope MUST fail closed (prevent double manager/worker).
	ln2, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		cancel1()
		t.Fatalf("listen2: %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if err2 := runControlPlane(ctx2, cfg, logger, ln2, nil, nil); err2 == nil || !strings.Contains(err2.Error(), "already active") {
		cancel1()
		_ = ln2.Close()
		t.Fatalf("expected double manager rejected by singleton lock, got %v", err2)
	}
	_ = ln2.Close()

	// Graceful stop releases the lock so a restarted control plane recovers cleanly.
	cancel1()
	if e := <-err1; e != nil {
		t.Fatalf("instance 1 shutdown error: %v", e)
	}
	ln3, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen3: %v", err)
	}
	ctx3, cancel3 := context.WithCancel(context.Background())
	ready3 := make(chan string, 1)
	err3 := make(chan error, 1)
	go func() { err3 <- runControlPlane(ctx3, cfg, logger, ln3, ready3, nil) }()
	select {
	case <-ready3:
	case e := <-err3:
		t.Fatalf("restarted instance 3 failed after lock release: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("instance 3 ready timeout")
	}
	cancel3()
	if e := <-err3; e != nil {
		t.Fatalf("instance 3 shutdown error: %v", e)
	}
}
