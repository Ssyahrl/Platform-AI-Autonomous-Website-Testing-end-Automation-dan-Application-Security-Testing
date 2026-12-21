package execution_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
)

func TestLifecycleSchedulerValidationAndDoubleStartGuard(t *testing.T) {
	h := setupExecutionHarness(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	baseCfg := execution.SchedulerConfig{
		ApprovalSweepInterval: execution.MinPollInterval,
		StaleReapInterval:     execution.MinPollInterval,
		OrphanReapInterval:    execution.MinPollInterval,
		ReapConfig: execution.ReapConfig{
			HeartbeatTimeout: 45 * time.Second,
			StartupGrace:     60 * time.Second,
		},
	}

	if _, err := execution.NewLifecycleScheduler(nil, h.execRepo, nil, baseCfg, logger); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("nil svc err = %v, want ErrValidation", err)
	}
	if _, err := execution.NewLifecycleScheduler(h.execSvc, nil, nil, baseCfg, logger); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("nil repo err = %v, want ErrValidation", err)
	}

	badInterval := baseCfg
	badInterval.ApprovalSweepInterval = 100 * time.Millisecond
	if _, err := execution.NewLifecycleScheduler(h.execSvc, h.execRepo, nil, badInterval, logger); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("too-fast interval err = %v, want ErrValidation", err)
	}

	sched, err := execution.NewLifecycleScheduler(h.execSvc, h.execRepo, nil, baseCfg, logger)
	if err != nil {
		t.Fatalf("NewLifecycleScheduler: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := sched.Start(ctx); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	if err := sched.Start(ctx); !errors.Is(err, execution.ErrSchedulerAlreadyRunning) {
		t.Fatalf("second Start err = %v, want ErrSchedulerAlreadyRunning", err)
	}

	cancel()
	sched.Wait()
}

func TestLifecycleSchedulerSweepsReapsAndPreservesActiveSecrets(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()

	// Seed expired approval (advance mock clock past 24h TTL before creating active jobs).
	expSeed := seedApprovedAutomationPlan(t, ctx, h, "sched-exp")
	h.clock.Advance(25 * time.Hour)

	staleSeed := seedApprovedAutomationPlan(t, ctx, h, "sched-stale")
	staleJob := enqueuePrimaryJob(t, ctx, h, staleSeed)
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-stale-sched"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob stale: ok=%v err=%v", ok, err)
	}
	staleCtr := "ctr-stale-sched"
	if _, err := h.execSvc.Transition(ctx, staleJob.ID, execution.StatusRunning, execution.TransitionOptions{
		ContainerID: &staleCtr,
	}); err != nil {
		t.Fatalf("Transition Running stale: %v", err)
	}
	// Backdate heartbeat & started_at past HeartbeatTimeout.
	if _, err := h.db.ExecContext(ctx, `UPDATE execution_jobs SET last_heartbeat_at = $1, started_at = $1 WHERE id = $2`,
		h.clock.Now().Add(-2*time.Minute), staleJob.ID); err != nil {
		t.Fatalf("backdate stale heartbeat: %v", err)
	}

	activeSeed := seedApprovedAutomationPlan(t, ctx, h, "sched-active")
	activeJob := enqueuePrimaryJob(t, ctx, h, activeSeed)
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-active-sched"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob active: ok=%v err=%v", ok, err)
	}
	activeCtr := "ctr-active-sched"
	if _, err := h.execSvc.Transition(ctx, activeJob.ID, execution.StatusRunning, execution.TransitionOptions{
		ContainerID: &activeCtr,
	}); err != nil {
		t.Fatalf("Transition Running active: %v", err)
	}

	// Setup tmpfs-enforced secret staging directories:
	// 1. activeJob directory MUST be preserved.
	// 2. staleJob (about to be reaped to TimedOut) / orphaned UUID directory MUST be reaped.
	secretsRoot := t.TempDir()
	masterKey := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	vault, err := crypto.NewVault(masterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mat, err := execution.NewFileSecretMaterializer(secretsRoot, vault, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}

	activeDir := filepath.Join(secretsRoot, activeJob.ID)
	orphanUUID := "99999999-9999-4999-8999-999999999999"
	orphanDir := filepath.Join(secretsRoot, orphanUUID)
	if err := os.MkdirAll(activeDir, 0o700); err != nil {
		t.Fatalf("mkdir activeDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(activeDir, "secret.txt"), []byte("keep"), 0o400); err != nil {
		t.Fatalf("write active secret: %v", err)
	}
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("mkdir orphanDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "orphan.txt"), []byte("remove"), 0o400); err != nil {
		t.Fatalf("write orphan secret: %v", err)
	}

	sched, err := execution.NewLifecycleScheduler(
		h.execSvc,
		h.execRepo,
		mat,
		execution.SchedulerConfig{
			ApprovalSweepInterval: execution.MinPollInterval,
			StaleReapInterval:     execution.MinPollInterval,
			OrphanReapInterval:    execution.MinPollInterval,
			ReapConfig: execution.ReapConfig{
				HeartbeatTimeout: 45 * time.Second,
				StartupGrace:     60 * time.Second,
			},
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("NewLifecycleScheduler: %v", err)
	}

	baseGoroutines := runtime.NumGoroutine()
	schedCtx, cancel := context.WithCancel(ctx)
	if err := sched.Start(schedCtx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := sched.Stats()
		if st.ApprovalSweepRuns >= 2 && st.StaleReapRuns >= 2 && st.OrphanReapRuns >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	cancel()
	sched.Wait()

	// Verify expired approval became Expired.
	appRec, err := h.approvalSvc.GetDetail(ctx, expSeed.UserID, expSeed.Approval.ID)
	if err != nil {
		t.Fatalf("GetDetail expired approval: %v", err)
	}
	if appRec.Status != approval.StatusExpired {
		t.Fatalf("expired approval status = %s, want %s", appRec.Status, approval.StatusExpired)
	}

	// Verify stale job became Failed (worker_crash) and active job remained Running.
	gotStale, err := h.execRepo.GetByID(ctx, staleJob.ID)
	if err != nil {
		t.Fatalf("GetByID stale: %v", err)
	}
	if gotStale.Status != execution.StatusFailed {
		t.Fatalf("stale job status = %s, want Failed", gotStale.Status)
	}
	if gotStale.FailureClassification == nil || *gotStale.FailureClassification != execution.FailureWorkerCrash {
		t.Fatalf("stale job failure_classification = %v, want %s", gotStale.FailureClassification, execution.FailureWorkerCrash)
	}

	gotActive, err := h.execRepo.GetByID(ctx, activeJob.ID)
	if err != nil {
		t.Fatalf("GetByID active: %v", err)
	}
	if gotActive.Status != execution.StatusRunning {
		t.Fatalf("active job status = %s, want Running", gotActive.Status)
	}

	// Verify active secret dir survived while orphan dir was cleaned up.
	if _, err := os.Stat(filepath.Join(activeDir, "secret.txt")); err != nil {
		t.Fatalf("active secret dir should remain untouched: %v", err)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("orphan secret dir should be removed, stat err = %v", err)
	}

	// Verify no background goroutines leaked after Wait().
	runtime.Gosched()
	time.Sleep(30 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak suspected: before=%d after=%d", baseGoroutines, after)
	}
}

func TestLifecycleSchedulerSurvivesTransientDBOutageAndRecovers(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()

	// Seed an isolated PostgreSQL DB name via an existing test DSN proxied through a toggleable TCP bridge.
	dsn := resolveTestDBDSN()
	if dsn == "" {
		t.Fatal("missing PostgreSQL test DSN")
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	pgTargetAddr := parsed.Host

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var blockDial atomic.Bool
	var connsMu sync.Mutex
	activeConns := make(map[net.Conn]struct{})
	dropActive := func() {
		connsMu.Lock()
		defer connsMu.Unlock()
		for c := range activeConns {
			_ = c.Close()
		}
		clear(activeConns)
	}

	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			if blockDial.Load() {
				_ = clientConn.Close()
				continue
			}
			srvConn, err := net.DialTimeout("tcp", pgTargetAddr, 2*time.Second)
			if err != nil {
				_ = clientConn.Close()
				continue
			}
			connsMu.Lock()
			activeConns[clientConn] = struct{}{}
			activeConns[srvConn] = struct{}{}
			connsMu.Unlock()

			go func(a, b net.Conn) {
				defer func() {
					_ = a.Close()
					_ = b.Close()
					connsMu.Lock()
					delete(activeConns, a)
					delete(activeConns, b)
					connsMu.Unlock()
				}()
				_, _ = io.Copy(a, b)
			}(clientConn, srvConn)
			go func(a, b net.Conn) {
				_, _ = io.Copy(b, a)
				_ = b.Close()
			}(clientConn, srvConn)
		}
	}()

	// Point DB pool to the proxy against the same test DB used by h.db.
	var dbName string
	if err := h.db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatalf("query current_database: %v", err)
	}
	proxyParsed := *parsed
	proxyParsed.Host = ln.Addr().String()
	proxyParsed.Path = "/" + strings.TrimPrefix(dbName, "/")

	proxyDB, err := database.Open(ctx, proxyParsed.String())
	if err != nil {
		t.Fatalf("open proxy DB: %v", err)
	}
	defer func() { _ = proxyDB.Close() }()

	auditSvc, err := auditlog.New(proxyDB)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}
	execRepo, err := execution.NewRepository(proxyDB)
	if err != nil {
		t.Fatalf("execution.NewRepository: %v", err)
	}
	execSvc, err := execution.NewService(proxyDB, execRepo, auditSvc, execution.WithApprovalExpirer(h.approvalSvc))
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}

	sched, err := execution.NewLifecycleScheduler(
		execSvc,
		execRepo,
		nil,
		execution.SchedulerConfig{
			ApprovalSweepInterval: execution.MinPollInterval,
			StaleReapInterval:     execution.MinPollInterval,
			OrphanReapInterval:    execution.MinPollInterval,
			ReapConfig: execution.ReapConfig{
				HeartbeatTimeout: 45 * time.Second,
				StartupGrace:     60 * time.Second,
			},
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("NewLifecycleScheduler: %v", err)
	}

	schedCtx, cancel := context.WithCancel(ctx)
	if err := sched.Start(schedCtx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Wait for at least one healthy tick.
	deadlineHealthy := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadlineHealthy) {
		if sched.Stats().StaleReapRuns >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sched.Stats().StaleReapRuns < 1 {
		cancel()
		sched.Wait()
		t.Fatalf("scheduler never ran healthy tick: %+v", sched.Stats())
	}

	// Simulate transient DB outage: block dials + sever existing proxy connections.
	blockDial.Store(true)
	dropActive()

	deadlineErr := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadlineErr) {
		if sched.Stats().StaleReapErrors >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	outageStats := sched.Stats()
	if outageStats.StaleReapErrors < 1 {
		cancel()
		sched.Wait()
		t.Fatalf("expected transient DB errors during outage, got %+v", outageStats)
	}

	// Restore DB connectivity and verify scheduler resumes clean runs without restarting.
	blockDial.Store(false)
	runsDuringOutage := sched.Stats().StaleReapRuns

	deadlineRecovered := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadlineRecovered) {
		if sched.Stats().StaleReapRuns > runsDuringOutage {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	recovered := sched.Stats()
	cancel()
	sched.Wait()
	_ = ln.Close()
	<-proxyDone

	if recovered.StaleReapRuns <= runsDuringOutage {
		t.Fatalf("scheduler did not recover after DB outage cleared: during=%d recovered=%+v", runsDuringOutage, recovered)
	}
}
