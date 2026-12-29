package execution

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/sca"
)

const (
	// DefaultHeavyConcurrency limits heavy browser/DAST workers (playwright, zap).
	DefaultHeavyConcurrency = 1
	// DefaultLightConcurrency limits lightweight workers (nuclei, source_audit, pdf_renderer).
	DefaultLightConcurrency = 2

	defaultManagerPollInterval   = 1 * time.Second
	defaultHeartbeatPollInterval = 1 * time.Second
	defaultLivePollInterval      = 125 * time.Millisecond
	defaultOrphanRuntimeInterval = 1 * time.Minute
	defaultLogDrainGrace         = 2 * time.Second
	defaultCancelDrainWait       = 3 * time.Second
	defaultOrphanLogTimeout      = 5 * time.Second
)

var (
	heavyWorkerTypes = []string{WorkerPlaywright, WorkerZAP}
	lightWorkerTypes = []string{WorkerNuclei, WorkerSourceAudit, "pdf_renderer"}
)

// ManagerConfig configures the Go Execution Manager Orchestrator & Egress Wiring.
type ManagerConfig struct {
	ManagerID             string
	// DBScope is an opaque 32-hex-char SHA-256 fingerprint of the database owning this manager.
	// Orphan reaping and container cleanup strictly refuse containers/networks with missing or different DBScope.
	DBScope               string
	WorkDir               string
	WorkerUser            string
	EgressProxyImage      string
	WorkerImages          map[string]string
	CommandBuilder        func(JobSpec) []string
	LabNetwork            string
	ExternalNetwork       string
	LabSubnetCIDR         string
	ExternalSubnetCIDR    string
	PollInterval          time.Duration
	HeartbeatPollInterval time.Duration
	LivePollInterval      time.Duration
	OrphanReapInterval    time.Duration
	HeavyConcurrency      int
	LightConcurrency      int
	StopTimeout           time.Duration
	MaxResultBytes        int64
	MaxArtifactBytes      int64
	MaxArtifacts          int
	MaxExecutionBytes     int64
	// LogRedactor optionally overrides default RedactExecutionText for container log scrubbing (e.g. failure injection in tests).
	LogRedactor func(line string, maxBytes int) (string, error)
	// InventoryIngestor optionally supplies a custom v1.2 inventory ingestor; when nil and DB/BlobStore are configured, NewManager builds one automatically.
	InventoryIngestor *InventoryIngestor
	// ImagesLockPath optionally points to deploy/images.lock to enforce immutable digest matching before launch.
	ImagesLockPath string
	// LockedImageDigests optionally supplies pre-loaded sha256 digests keyed by deploy/images.lock section name.
	LockedImageDigests map[string]string
	// GitHubAcquireConfig configures controlled host-side GitHub repository acquisition for WorkerSourceAudit.
	GitHubAcquireConfig GitHubAcquireConfig
	// GitHubConnectionTokenResolver resolves a short-lived read-only GitHub token strictly on the host side
	// from Vault-backed github_connections for WorkerSourceAudit acquisition (never mounted into workers).
	GitHubConnectionTokenResolver func(ctx context.Context, ownerUserID, connectionID string) (string, error)
	// GitHubTargetConnectionLookup optionally overrides PostgreSQL lookup of (ownerUserID, connectionID, status)
	// for an execution job's linked github_repo target (used by controlled unit tests).
	GitHubTargetConnectionLookup func(ctx context.Context, execID, projectID string) (ownerUserID, connectionID, status string, err error)
	// RepoAcquirer optionally overrides default AcquireGitHubRepository for controlled integration tests.
	RepoAcquirer func(ctx context.Context, req GitHubAcquireRequest, scopeLimits *JobSpecRepoLimits) (GitHubAcquireResult, error)
	// SCAVulnDBPath optionally points to the checksum-verified offline advisory JSON database.
	SCAVulnDBPath string
	// SCAVulnDBSHA256 optionally pins the expected SHA-256 hex digest of SCAVulnDBPath.
	SCAVulnDBSHA256 string
	// AutonomousCoordinator optionally enables automatic AgentCoordinator activation for eligible v1.1 autonomous Playwright jobs.
	AutonomousCoordinator *AutonomousCoordinatorDeps
}

// Manager orchestrates PostgreSQL job claiming, heavy/light concurrency semaphores,
// per-execution isolated Docker bridges and Controlled Egress Proxy lifecycles, 0400 secret staging,
// heartbeat monitoring, host-side /work/out result/evidence ingestion, cancellation, and crash recovery.
type Manager struct {
	svc               *Service
	repo              *Repository
	orch              *DispatchOrchestrator
	rt                runtime.ExecIsolationRuntime
	cfg               ManagerConfig
	logger            *slog.Logger
	inventoryIngestor *InventoryIngestor
	lockedDigests     map[string]string

	heavySem chan struct{}
	lightSem chan struct{}

	started atomic.Bool
	seq     atomic.Int64
	wg      sync.WaitGroup

	activeMu sync.Mutex
	active   map[string]*activeExecHandle

	reapMu sync.Mutex
}

type activeExecHandle struct {
	execID      string
	attempt     int
	workDir     string
	execNetName string
	proxyCID    string
	workerCID   string
	spec        *JobSpec
	adminClient *ProxyAdminClient
	contactSrv  *TargetContactServer
	secretClean func() error
	cancelFn    context.CancelFunc
	persistDone chan struct{}

	mu          sync.Mutex
	cleanupOnce sync.Once
}

// ErrManagerAlreadyActive indicates another control plane process already holds the singleton
// PostgreSQL advisory lock for this database scope.
var ErrManagerAlreadyActive = errors.New("execution: another execution manager is already active for this database scope")

func managerAdvisoryLockKey(dbScope string) (int64, error) {
	norm, err := runtime.ValidateDBScope(dbScope)
	if err != nil {
		return 0, err
	}
	b, err := hex.DecodeString(norm[:16])
	if err != nil || len(b) != 8 {
		return 0, fmt.Errorf("%w: invalid db_scope hex for advisory lock", ErrValidation)
	}
	return int64(binary.BigEndian.Uint64(b)), nil // #nosec G115 -- deterministic PostgreSQL advisory lock key
}

// AcquireManagerSingletonLock acquires a session-level PostgreSQL advisory lock bound to dbScope
// on a dedicated connection so two sentriq-server processes cannot double-dispatch workers on the
// same database. Callers MUST invoke release after execMgr.Wait() finishes.
func AcquireManagerSingletonLock(ctx context.Context, db *sql.DB, dbScope string) (func(), error) {
	if db == nil {
		return nil, ErrNilDB
	}
	key, err := managerAdvisoryLockKey(dbScope)
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire singleton lock conn: %w", err)
	}
	var locked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&locked); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("pg_try_advisory_lock: %w", err)
	}
	if !locked {
		_ = conn.Close()
		return nil, fmt.Errorf("%w (db_scope=%s)", ErrManagerAlreadyActive, dbScope)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			uCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = conn.ExecContext(uCtx, `SELECT pg_advisory_unlock($1)`, key)
			_ = conn.Close()
		})
	}
	return release, nil
}

// NewManager builds a validated Manager wiring DispatchOrchestrator,
// Docker ExecIsolationRuntime, and Controlled Egress Proxy lifecycles.
func NewManager(
	svc *Service,
	repo *Repository,
	orch *DispatchOrchestrator,
	rt runtime.ExecIsolationRuntime,
	cfg ManagerConfig,
	logger *slog.Logger,
) (*Manager, error) {
	if svc == nil {
		return nil, fmt.Errorf("%w: execution service must not be nil", ErrValidation)
	}
	if repo == nil {
		return nil, fmt.Errorf("%w: execution repository must not be nil", ErrValidation)
	}
	if orch == nil {
		return nil, fmt.Errorf("%w: dispatch orchestrator must not be nil", ErrValidation)
	}
	if rt == nil {
		return nil, fmt.Errorf("%w: execution isolation runtime must not be nil", ErrValidation)
	}
	if logger == nil {
		logger = slog.Default()
	}

	rtOwnerInstance := ""
	if scoped, ok := rt.(interface{ OwnerInstanceID() string }); ok {
		rtOwnerInstance = strings.TrimSpace(scoped.OwnerInstanceID())
	}
	if strings.TrimSpace(cfg.ManagerID) == "" {
		if rtOwnerInstance != "" {
			normMgrID, vErr := runtime.ValidateInstanceID(rtOwnerInstance)
			if vErr != nil {
				return nil, fmt.Errorf("invalid runtime OwnerInstanceID: %w", vErr)
			}
			cfg.ManagerID = normMgrID
		} else {
			genID, gErr := runtime.GenerateInstanceID("mgr")
			if gErr != nil {
				return nil, fmt.Errorf("generate manager instance id: %w", gErr)
			}
			cfg.ManagerID = genID
		}
	} else {
		normMgrID, vErr := runtime.ValidateInstanceID(cfg.ManagerID)
		if vErr != nil {
			return nil, fmt.Errorf("invalid ManagerID: %w", vErr)
		}
		if rtOwnerInstance != "" && normMgrID != rtOwnerInstance {
			return nil, fmt.Errorf("%w: manager instance_id does not match runtime owner instance_id", ErrValidation)
		}
		cfg.ManagerID = normMgrID
	}

	rtOwnerScope := ""
	if scoped, ok := rt.(interface{ OwnerDBScope() string }); ok {
		rtOwnerScope = strings.TrimSpace(scoped.OwnerDBScope())
	}
	if strings.TrimSpace(cfg.DBScope) != "" {
		normScope, sErr := runtime.ValidateDBScope(cfg.DBScope)
		if sErr != nil {
			return nil, fmt.Errorf("invalid ManagerConfig.DBScope: %w", sErr)
		}
		cfg.DBScope = normScope
	} else if svc.db != nil {
		resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 5*time.Second)
		resolved, rErr := runtime.ResolveDBScopeFromSQL(resolveCtx, svc.db, "")
		resolveCancel()
		if rErr != nil {
			return nil, fmt.Errorf("resolve manager database ownership scope: %w", rErr)
		}
		cfg.DBScope = resolved
	} else if rtOwnerScope != "" {
		normScope, sErr := runtime.ValidateDBScope(rtOwnerScope)
		if sErr != nil {
			return nil, fmt.Errorf("invalid runtime owner db_scope: %w", sErr)
		}
		cfg.DBScope = normScope
	}
	if rtOwnerScope != "" {
		normRTScope, sErr := runtime.ValidateDBScope(rtOwnerScope)
		if sErr != nil {
			return nil, fmt.Errorf("invalid runtime owner db_scope: %w", sErr)
		}
		if cfg.DBScope != "" && normRTScope != cfg.DBScope {
			return nil, fmt.Errorf("%w: manager db_scope does not match runtime owner db_scope", ErrValidation)
		}
		cfg.DBScope = normRTScope
	}
	if strings.TrimSpace(cfg.WorkDir) == "" {
		cfg.WorkDir = filepath.Join(os.TempDir(), "sentriq-exec-work")
	}
	cfg.WorkDir = filepath.Clean(cfg.WorkDir)
	if !filepath.IsAbs(cfg.WorkDir) {
		return nil, fmt.Errorf("%w: manager WorkDir must be an absolute path", ErrValidation)
	}
	if strings.TrimSpace(cfg.WorkerUser) == "" {
		cfg.WorkerUser = runtime.DefaultNonRootUser
	}
	if strings.TrimSpace(cfg.LabNetwork) == "" {
		cfg.LabNetwork = runtime.DefaultLabTargetsNetwork
	}
	if strings.TrimSpace(cfg.ExternalNetwork) == "" {
		cfg.ExternalNetwork = runtime.DefaultEgressExternalNetwork
	}
	if strings.TrimSpace(cfg.LabSubnetCIDR) == "" {
		cfg.LabSubnetCIDR = "172.29.0.0/24"
	}
	if strings.TrimSpace(cfg.ExternalSubnetCIDR) == "" {
		cfg.ExternalSubnetCIDR = "172.30.0.0/24"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultManagerPollInterval
	}
	if cfg.HeartbeatPollInterval <= 0 {
		cfg.HeartbeatPollInterval = defaultHeartbeatPollInterval
	}
	if cfg.LivePollInterval <= 0 {
		cfg.LivePollInterval = defaultLivePollInterval
	}
	if cfg.OrphanReapInterval <= 0 {
		cfg.OrphanReapInterval = defaultOrphanRuntimeInterval
	}
	if cfg.HeavyConcurrency <= 0 {
		cfg.HeavyConcurrency = DefaultHeavyConcurrency
	}
	if cfg.LightConcurrency <= 0 {
		cfg.LightConcurrency = DefaultLightConcurrency
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = runtime.DefaultStopTimeout
	}
	if cfg.MaxResultBytes <= 0 {
		cfg.MaxResultBytes = DefaultMaxResultPayloadBytes
	}
	if cfg.MaxArtifactBytes <= 0 {
		cfg.MaxArtifactBytes = DefaultMaxArtifactBytes
	}
	if cfg.MaxArtifacts <= 0 {
		cfg.MaxArtifacts = DefaultMaxArtifactsPerResult
	}
	if cfg.MaxExecutionBytes <= 0 {
		cfg.MaxExecutionBytes = DefaultMaxExecutionEvidenceBytes
	}

	if strings.TrimSpace(cfg.EgressProxyImage) == "" {
		return nil, fmt.Errorf("%w: EgressProxyImage digest reference is required", ErrValidation)
	}
	if _, err := runtime.ParsePinnedImage(cfg.EgressProxyImage); err != nil {
		return nil, fmt.Errorf("invalid EgressProxyImage: %w", err)
	}
	for wt, img := range cfg.WorkerImages {
		if strings.TrimSpace(img) == "" {
			continue
		}
		if _, err := runtime.ParsePinnedImage(img); err != nil {
			return nil, fmt.Errorf("invalid WorkerImages[%s]: %w", wt, err)
		}
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		return nil, fmt.Errorf("create execution manager work dir: %w", err)
	}

	invIngestor := cfg.InventoryIngestor
	if invIngestor == nil && svc.db != nil && svc.blobStore != nil {
		var ingErr error
		invIngestor, ingErr = NewInventoryIngestor(svc.db, svc.blobStore, svc.audit)
		if ingErr != nil {
			return nil, fmt.Errorf("build default inventory ingestor: %w", ingErr)
		}
	}

	lockedDigests := make(map[string]string, len(cfg.LockedImageDigests))
	for k, v := range cfg.LockedImageDigests {
		if strings.TrimSpace(v) != "" {
			lockedDigests[k] = strings.TrimSpace(v)
		}
	}
	if strings.TrimSpace(cfg.ImagesLockPath) != "" {
		loaded, lErr := LoadLockedImageDigests(strings.TrimSpace(cfg.ImagesLockPath))
		if lErr != nil {
			return nil, fmt.Errorf("load images.lock: %w", lErr)
		}
		for k, v := range loaded {
			lockedDigests[k] = v
		}
	}

	m := &Manager{
		svc:               svc,
		repo:              repo,
		orch:              orch,
		rt:                rt,
		cfg:               cfg,
		logger:            logger,
		inventoryIngestor: invIngestor,
		lockedDigests:     lockedDigests,
		heavySem:          make(chan struct{}, cfg.HeavyConcurrency),
		lightSem:          make(chan struct{}, cfg.LightConcurrency),
		active:            make(map[string]*activeExecHandle),
	}
	svc.SetRuntimeTerminator(m)
	return m, nil
}

// Start launches background claim/dispatch, orphan runtime recovery, and graceful drain on ctx cancel.
func (m *Manager) Start(ctx context.Context) error {
	if !m.started.CompareAndSwap(false, true) {
		return ErrSchedulerAlreadyRunning
	}

	// Perform initial crash recovery before dispatching new jobs.
	m.reapOrphansSafe(ctx)

	m.wg.Add(2)
	go func() {
		defer m.wg.Done()
		m.logger.Info("execution_manager_started",
			slog.String("manager_id", m.cfg.ManagerID),
			slog.String("db_scope", m.cfg.DBScope),
			slog.Int("heavy_slots", m.cfg.HeavyConcurrency),
			slog.Int("light_slots", m.cfg.LightConcurrency),
		)
		ticker := time.NewTicker(m.cfg.PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				m.logger.Info("execution_manager_stopping", slog.String("manager_id", m.cfg.ManagerID))
				return
			case <-ticker.C:
				_, _ = m.StepOnce(ctx)
			}
		}
	}()

	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(m.cfg.OrphanReapInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.reapOrphansSafe(ctx)
			}
		}
	}()
	return nil
}

// Wait blocks until all active managed execution goroutines and cleanup finish after ctx cancellation.
func (m *Manager) Wait() {
	m.wg.Wait()
}

// StepOnce checks free heavy/light semaphore slots, claims matching Queued jobs without blocking,
// and starts asynchronous execution runners. Returns the number of claimed jobs dispatched.
func (m *Manager) StepOnce(ctx context.Context) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	heavyCount, err := m.claimAndSpawnClass(ctx, m.heavySem, heavyWorkerTypes)
	if err != nil {
		return heavyCount, err
	}
	lightCount, err := m.claimAndSpawnClass(ctx, m.lightSem, lightWorkerTypes)
	return heavyCount + lightCount, err
}

func (m *Manager) claimAndSpawnClass(ctx context.Context, sem chan struct{}, workerTypes []string) (int, error) {
	dispatched := 0
	for {
		if ctx.Err() != nil {
			return dispatched, nil
		}
		select {
		case sem <- struct{}{}:
			claimed, ok, err := m.tryClaimForClass(ctx, workerTypes)
			if err != nil {
				<-sem
				return dispatched, err
			}
			if !ok {
				<-sem
				return dispatched, nil
			}
			dispatched++
			m.spawnRunner(ctx, claimed, sem)
		default:
			return dispatched, nil
		}
	}
}

// TerminateExecution idempotently stops/removes active worker+proxy containers, revokes proxy leases,
// tears down the isolated execution network, and wipes secrets/workdirs for executionID.
func (m *Manager) TerminateExecution(ctx context.Context, executionID string) (bool, error) {
	normID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return false, ErrValidation
	}

	m.activeMu.Lock()
	h := m.active[normID]
	m.activeMu.Unlock()

	terminated := false
	if h != nil {
		// Stop worker container first so final stdout/stderr lines flush before log stream closes.
		h.mu.Lock()
		workerCID := h.workerCID
		persistDone := h.persistDone
		cancelFn := h.cancelFn
		h.mu.Unlock()

		if workerCID != "" {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), m.cfg.StopTimeout+5*time.Second)
			_, _ = m.rt.StopContainer(stopCtx, workerCID, m.cfg.StopTimeout)
			stopCancel()
		}
		if cancelFn != nil {
			cancelFn()
		}
		// Wait briefly for runExecution to finish draining logs and persisting crash/partial evidence
		// before cleanupRuntime removes the container and /work/out directory.
		if persistDone != nil {
			drainTimer := time.NewTimer(defaultCancelDrainWait)
			select {
			case <-persistDone:
			case <-ctx.Done():
			case <-drainTimer.C:
			}
			drainTimer.Stop()
		}
		h.cleanupRuntime(ctx, m.rt, m.cfg.StopTimeout, m.logger)
		terminated = true
	}

	// Fallback check against Docker Engine for containers not tracked in memory (e.g., after crash/restart).
	containers, err := m.rt.ListManagedContainers(ctx)
	if err == nil {
		for _, c := range containers {
			if c.ExecutionID == normID {
				if !m.isContainerOwnedByManager(c) {
					m.logger.Warn("skipping_foreign_container_on_terminate",
						slog.String("execution_id", normID),
						slog.String("container_id", c.ID),
					)
					continue
				}
				m.harvestAndRemoveContainer(ctx, c, "terminate_fallback_recovery")
				terminated = true
			}
		}
	}
	for _, attempt := range []int{1, 2} {
		if netName, nErr := runtime.ExecNetworkName(normID, attempt); nErr == nil {
			_ = m.rt.RemoveIsolatedExecNetwork(ctx, netName)
		}
	}
	return terminated, err
}

func (m *Manager) tryClaimForClass(ctx context.Context, workerTypes []string) (Job, bool, error) {
	workerID := fmt.Sprintf("%s-w%d", m.cfg.ManagerID, m.seq.Add(1))
	return m.svc.ClaimNextJob(ctx, ClaimRequest{
		WorkerID:    workerID,
		WorkerTypes: workerTypes,
	})
}

func (m *Manager) spawnRunner(ctx context.Context, claimed Job, sem chan struct{}) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer func() { <-sem }()
		m.runExecution(ctx, claimed)
	}()
}

func (m *Manager) runExecution(parentCtx context.Context, claimed Job) {
	workerID := ""
	if claimed.WorkerID != nil {
		workerID = *claimed.WorkerID
	}

	runCtx, cancelRun := context.WithCancel(parentCtx)
	defer cancelRun()

	workDir := filepath.Join(m.cfg.WorkDir, fmt.Sprintf("%s-a%d", claimed.ID, claimed.AttemptNumber))
	outDir := filepath.Join(workDir, "out")
	sockDir := filepath.Join(workDir, "proxy")
	specPath := filepath.Join(workDir, "spec.json")

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		m.failPreDispatch(claimed.ID, "failed to allocate execution workspace")
		return
	}
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		_ = os.RemoveAll(workDir)
		m.failPreDispatch(claimed.ID, "failed to allocate proxy socket directory")
		return
	}

	h := &activeExecHandle{
		execID:      claimed.ID,
		attempt:     claimed.AttemptNumber,
		workDir:     workDir,
		cancelFn:    cancelRun,
		persistDone: make(chan struct{}),
	}
	var persistOnce sync.Once
	markPersistDone := func() {
		persistOnce.Do(func() {
			close(h.persistDone)
		})
	}
	m.activeMu.Lock()
	m.active[claimed.ID] = h
	m.activeMu.Unlock()

	defer func() {
		markPersistDone()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), m.cfg.StopTimeout+10*time.Second)
		defer cleanupCancel()
		h.cleanupRuntime(cleanupCtx, m.rt, m.cfg.StopTimeout, m.logger)
		m.activeMu.Lock()
		delete(m.active, claimed.ID)
		m.activeMu.Unlock()
	}()

	disp := &dockerRuntimeDispatcher{
		mgr:      m,
		handle:   h,
		workDir:  workDir,
		outDir:   outDir,
		sockDir:  sockDir,
		specPath: specPath,
	}

	runningJob, dispRes, err := m.orch.PrepareAndDispatch(runCtx, claimed.ID, workerID, disp)
	if dispRes.SecretCleanup != nil {
		h.mu.Lock()
		h.secretClean = dispRes.SecretCleanup
		h.mu.Unlock()
	}
	if err != nil {
		var unkErr *DispatchUnknownOutcomeError
		if errors.As(err, &unkErr) && unkErr.SecretCleanup != nil {
			h.mu.Lock()
			h.secretClean = unkErr.SecretCleanup
			h.mu.Unlock()
		}
		m.logger.Warn("execution_dispatch_aborted",
			slog.String("execution_id", claimed.ID),
			slog.String("error", err.Error()),
		)
		return
	}

	if runningJob.WorkerType == WorkerPlaywright {
		_, _ = m.svc.EnsureBrowserSession(runCtx, runningJob.ID, BrowserSessionInput{
			BrowserName: defaultBrowserName,
			Viewport:    defaultBrowserViewport,
		})
	}
	allowedTCIDs := extractAllowedTestCaseIDs(runningJob.FrozenTestCases)

	// Start host-side /work/out heartbeat poller, live frame/step IPC watcher, and Docker log streamer.
	hbCtx, cancelHB := context.WithCancel(runCtx)
	var hbWG sync.WaitGroup
	hbWG.Add(1)
	go func() {
		defer hbWG.Done()
		m.pollHeartbeatLoop(hbCtx, runningJob.ID, workerID, outDir)
	}()

	liveCtx, cancelLive := context.WithCancel(runCtx)
	var liveWG sync.WaitGroup
	liveWG.Add(1)
	allowStepTelemetry := runningJob.Module != ModuleExploration && len(allowedTCIDs) > 0
	go func() {
		defer liveWG.Done()
		m.pollLiveIPCLoop(liveCtx, runningJob.ID, workerID, runningJob.AttemptNumber, runningJob.WorkerType == WorkerPlaywright, allowStepTelemetry, outDir, allowedTCIDs)
	}()

	// Derive logCtx independently of runCtx so Cancel/shutdown does not abort final log drain prematurely.
	logCtx, cancelLog := context.WithCancel(context.Background())
	var logWG sync.WaitGroup
	logBuf := newContainerLogBuffer(m.cfg.LogRedactor)
	if logStreamer, ok := m.rt.(runtime.ContainerLogStreamer); ok {
		logWG.Add(1)
		go func() {
			defer logWG.Done()
			_ = logStreamer.StreamContainerLogs(logCtx, dispRes.ContainerID, runtime.LogStreamOptions{
				Follow:       true,
				Tail:         "all",
				MaxLineBytes: MaxLogMessageBytes,
			}, func(line runtime.ContainerLogLine) {
				redacted, failed := logBuf.Append(line.Stream, line.Line, line.Timestamp)
				if failed {
					// Never publish raw line on redaction failure.
					if broker := m.svc.EventBroker(); broker != nil {
						broker.PublishLog(runningJob.ID, line.Stream, "error", containerLogRedactionFailedMarker, line.Timestamp)
					}
					return
				}
				if broker := m.svc.EventBroker(); broker != nil && redacted != "" {
					broker.PublishLog(runningJob.ID, line.Stream, "", redacted, line.Timestamp)
				}
			})
		}()
	}

	coordCtx, cancelCoord := context.WithCancel(runCtx)
	var coordWG sync.WaitGroup
	h.mu.Lock()
	var dispatchedSpec *JobSpec
	if h.spec != nil {
		cp := *h.spec
		dispatchedSpec = &cp
	}
	h.mu.Unlock()
	if runningJob.WorkerType == WorkerPlaywright &&
		dispatchedSpec != nil &&
		dispatchedSpec.SchemaVersion == JobSpecSchemaVersionV1_1 &&
		dispatchedSpec.AutonomousEnvelope != nil &&
		dispatchedSpec.Runtime != nil &&
		dispatchedSpec.Runtime.ControlDir == WorkerControlDir &&
		m.cfg.AutonomousCoordinator != nil {
		coordTimeout := time.Duration(runningJob.TimeoutSeconds) * time.Second
		if coordTimeout <= 0 {
			coordTimeout = time.Duration(DefaultTimeoutSeconds) * time.Second
		}
		coordWG.Add(1)
		go func() {
			defer coordWG.Done()
			m.runAutonomousCoordinator(coordCtx, runningJob, *dispatchedSpec, workDir, outDir, coordTimeout, cancelRun)
		}()
	}

	execTimeout := time.Duration(runningJob.TimeoutSeconds) * time.Second
	if execTimeout <= 0 {
		execTimeout = time.Duration(DefaultTimeoutSeconds) * time.Second
	}
	waitCtx, cancelWait := context.WithTimeout(runCtx, execTimeout)
	waitRes, waitErr := m.rt.WaitContainer(waitCtx, dispRes.ContainerID)
	cancelWait()

	cancelCoord()
	coordWG.Wait()

	cancelHB()
	hbWG.Wait()

	isTimeout := errors.Is(waitErr, context.DeadlineExceeded) || waitRes.TimedOut
	if isTimeout {
		// Stop the container before draining logs so final SIGTERM/stderr output reaches EOF.
		stopCtx, stopCancel := context.WithTimeout(context.Background(), m.cfg.StopTimeout+5*time.Second)
		_, _ = m.rt.StopContainer(stopCtx, dispRes.ContainerID, m.cfg.StopTimeout)
		stopCancel()
	} else if runCtx.Err() != nil {
		// Ensure container is stopped on shutdown/Cancel so final logs flush before EOF drain.
		stopCtx, stopCancel := context.WithTimeout(context.Background(), m.cfg.StopTimeout+5*time.Second)
		_, _ = m.rt.StopContainer(stopCtx, dispRes.ContainerID, m.cfg.StopTimeout)
		stopCancel()
	}

	// Drain log EOF after container exit before cancelling follow stream, then stop live IPC & close browser session.
	logDone := make(chan struct{})
	go func() {
		logWG.Wait()
		close(logDone)
	}()
	drainTimer := time.NewTimer(defaultLogDrainGrace)
	select {
	case <-logDone:
	case <-drainTimer.C:
	}
	drainTimer.Stop()
	cancelLog()
	<-logDone
	logSnap := logBuf.Snapshot()

	cancelLive()
	liveWG.Wait()

	if runningJob.WorkerType == WorkerPlaywright {
		bsCtx, bsCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _, _ = m.svc.CloseBrowserSession(bsCtx, runningJob.ID)
		bsCancel()
	}

	// Check current DB status first (e.g. concurrent cancellation).
	cur, getErr := m.svc.GetByID(context.Background(), runningJob.ID)
	if getErr == nil && IsTerminal(cur.Status) {
		if cur.Status != StatusCompleted {
			fc := FailureCancelled
			if cur.FailureClassification != nil && *cur.FailureClassification != "" {
				fc = *cur.FailureClassification
			}
			msg := "execution terminated while active"
			if cur.ErrorMessage != nil && *cur.ErrorMessage != "" {
				msg = *cur.ErrorMessage
			}
			persistCtx, persistCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, _ = m.attachHostCrashEvidence(persistCtx, cur, waitRes, logSnap, outDir, fc, msg, "terminal_concurrent_recovery")
			persistCancel()
		}
		markPersistDone()
		return
	}

	// Timeout handling.
	if isTimeout {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), m.cfg.StopTimeout+5*time.Second)
		_ = m.rt.RemoveContainer(stopCtx, dispRes.ContainerID, runtime.RemoveOptions{
			ForceAfterStopTimeout: true,
			GracefulTimeout:       m.cfg.StopTimeout,
		})
		stopCancel()
		const toMsg = "worker execution exceeded timeout_seconds"
		if !m.ingestFailureDiagnostics(runningJob, workerID, StatusTimedOut, FailureTimeout, toMsg, logSnap, outDir, waitRes, "execution_timeout") {
			m.finalizeTerminalTransition(runningJob.ID, StatusTimedOut, FailureTimeout, toMsg, "execution_timeout")
			if curAfter, gErr := m.svc.GetByID(context.Background(), runningJob.ID); gErr == nil && curAfter.Status != StatusCompleted {
				persistCtx, persistCancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = m.attachHostCrashEvidence(persistCtx, curAfter, waitRes, logSnap, outDir, FailureTimeout, toMsg, "execution_timeout_fallback")
				persistCancel()
			}
		}
		markPersistDone()
		return
	}
	if runCtx.Err() != nil {
		// Parent context cancelled (shutdown or Cancel). Preserve diagnostics/partial evidence without altering terminal status.
		targetJob := runningJob
		if getErr == nil {
			targetJob = cur
		}
		if targetJob.Status != StatusCompleted {
			fc := FailureCancelled
			msg := "execution interrupted by control plane cancellation or shutdown"
			if targetJob.FailureClassification != nil && *targetJob.FailureClassification != "" {
				fc = *targetJob.FailureClassification
			}
			if targetJob.ErrorMessage != nil && *targetJob.ErrorMessage != "" {
				msg = *targetJob.ErrorMessage
			}
			persistCtx, persistCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, _ = m.attachHostCrashEvidence(persistCtx, targetJob, waitRes, logSnap, outDir, fc, msg, "cancellation_or_shutdown")
			persistCancel()
		}
		markPersistDone()
		return
	}

	if waitErr != nil {
		const waitMsg = "worker runtime monitor failed"
		if !m.ingestFailureDiagnostics(runningJob, workerID, StatusFailed, FailureWorkerCrash, waitMsg, logSnap, outDir, waitRes, "runtime_wait_error") {
			m.finalizeTerminalTransition(runningJob.ID, StatusFailed, FailureWorkerCrash, waitMsg, "runtime_wait_error")
			if curAfter, gErr := m.svc.GetByID(context.Background(), runningJob.ID); gErr == nil && curAfter.Status != StatusCompleted {
				persistCtx, persistCancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = m.attachHostCrashEvidence(persistCtx, curAfter, waitRes, logSnap, outDir, FailureWorkerCrash, waitMsg, "runtime_wait_error_fallback")
				persistCancel()
			}
		}
		markPersistDone()
		return
	}
	if waitRes.ExitCode != 0 || waitRes.OOMKilled {
		fc := waitRes.FailureClassification
		if fc == "" {
			fc = FailureWorkerCrash
		}
		msg := waitRes.ErrorMessage
		if msg == "" {
			if waitRes.OOMKilled {
				msg = fmt.Sprintf("worker container was terminated by OOM killer (exit code %d)", waitRes.ExitCode)
			} else {
				msg = fmt.Sprintf("worker container exited with code %d", waitRes.ExitCode)
			}
		}
		if !m.ingestFailureDiagnostics(runningJob, workerID, StatusFailed, fc, msg, logSnap, outDir, waitRes, "worker_nonzero_exit") {
			m.finalizeTerminalTransition(runningJob.ID, StatusFailed, fc, msg, "worker_nonzero_exit")
			if curAfter, gErr := m.svc.GetByID(context.Background(), runningJob.ID); gErr == nil && curAfter.Status != StatusCompleted {
				persistCtx, persistCancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = m.attachHostCrashEvidence(persistCtx, curAfter, waitRes, logSnap, outDir, fc, msg, "worker_nonzero_exit_fallback")
				persistCancel()
			}
		}
		markPersistDone()
		return
	}

	// Exit code 0: stream /work/out artifacts & /work/out/result.json securely via WorkerToken boundaries.
	m.ingestCompletedWorkspace(runningJob, workerID, outDir, logSnap)
	markPersistDone()
}

const (
	hostLogsPrefix                    = "host-logs/"
	hostContainerLogRelPath           = "host-logs/container-stdio.log"
	hostDiagnosticSummaryRelPath      = "host-logs/diagnostic-summary.json"
	maxCapturedContainerLogSize       = 1 << 20   // 1 MiB bounded host stdio capture
	containerLogHeadBytes             = 256 << 10 // 256 KiB startup head retained
	containerLogTailBytes             = 704 << 10 // 704 KiB rolling crash tail retained
	containerLogTruncNotice           = "\n[TRUNCATED: container log capture exceeded 1048576 bytes]\n"
	containerLogRedactionFailedMarker = "[LOG_REDACTION_FAILED: raw line discarded]"
	reasonRedactionFailedMarker       = "[REASON_REDACTION_FAILED: raw message discarded]"
)

type containerLogSnapshot struct {
	Data               []byte
	TotalRedactedBytes int64
	DroppedBytes       int64
	LinesCaptured      int64
	LinesDropped       int64
	Truncated          bool
	RedactionFailed    bool
	RedactionErrors    int64
	CapturedAt         time.Time
}

type diagnosticSummary struct {
	ExecutionID             string    `json:"execution_id"`
	AttemptNumber           int       `json:"attempt_number"`
	Status                  string    `json:"status"`
	FailureClassification   string    `json:"failure_classification"`
	ExitCode                int       `json:"exit_code"`
	OOMKilled               bool      `json:"oom_killed"`
	TimedOut                bool      `json:"timed_out"`
	Reason                  string    `json:"reason"`
	RecoverySource          string    `json:"recovery_source"`
	CapturedAt              time.Time `json:"captured_at"`
	LogBytesTotal           int64     `json:"log_bytes_total"`
	LogBytesCaptured        int       `json:"log_bytes_captured"`
	LogBytesDropped         int64     `json:"log_bytes_dropped"`
	LogLinesCaptured        int64     `json:"log_lines_captured"`
	LogLinesDropped         int64     `json:"log_lines_dropped"`
	LogTruncated            bool      `json:"log_truncated"`
	RedactionFailed         bool      `json:"redaction_failed"`
	RedactionErrors         int64     `json:"redaction_errors"`
	PartialArtifactsSaved   int       `json:"partial_artifacts_saved"`
	PartialArtifactsSkipped int       `json:"partial_artifacts_skipped"`
	PartialRecoveryAborted  bool      `json:"partial_recovery_aborted"`
}

func defaultLogRedactor(line string, maxBytes int) (string, error) {
	return RedactExecutionText(line, maxBytes), nil
}

func safeRedactText(redactor func(string, int) (string, error), raw string, maxBytes int, fallback string) (out string, failed bool) {
	fn := redactor
	if fn == nil {
		fn = defaultLogRedactor
	}
	defer func() {
		if r := recover(); r != nil {
			out = fallback
			failed = true
		}
	}()
	res, err := fn(raw, maxBytes)
	if err != nil {
		return fallback, true
	}
	if maxBytes > 0 && len(res) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(res[cut]) {
			cut--
		}
		res = strings.TrimSpace(res[:cut])
	}
	return res, false
}

func sanitizeLogStreamName(stream string) string {
	switch strings.ToLower(strings.TrimSpace(stream)) {
	case "stdout":
		return "stdout"
	case "stderr":
		return "stderr"
	default:
		return "system"
	}
}

type containerLogBuffer struct {
	mu                 sync.Mutex
	redactor           func(string, int) (string, error)
	head               []byte
	headFull           bool
	tail               []byte
	tailCap            int
	tailPos            int
	tailLen            int
	totalRedactedBytes int64
	droppedBytes       int64
	linesCaptured      int64
	linesDropped       int64
	truncated          bool
	redactionFailed    bool
	redactionErrors    int64
	capturedAt         time.Time
}

func newContainerLogBuffer(redactor func(string, int) (string, error)) *containerLogBuffer {
	tailCap := containerLogTailBytes
	maxTail := maxCapturedContainerLogSize - containerLogHeadBytes - len(containerLogTruncNotice) - 128
	if tailCap > maxTail {
		tailCap = maxTail
	}
	if tailCap < 0 {
		tailCap = 0
	}
	return &containerLogBuffer{
		redactor: redactor,
		head:     make([]byte, 0, min(containerLogHeadBytes, 8192)),
		tailCap:  tailCap,
	}
}

func (b *containerLogBuffer) Append(stream, line string, ts time.Time) (string, bool) {
	redacted, failed := safeRedactText(b.redactor, line, MaxLogMessageBytes, containerLogRedactionFailedMarker)
	if !failed && redacted == "" {
		return "", false
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsStr := ts.UTC().Format(time.RFC3339Nano)
	entry := "[" + tsStr + "] [" + sanitizeLogStreamName(stream) + "] " + redacted + "\n"

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.tailCap == 0 {
		maxTail := maxCapturedContainerLogSize - containerLogHeadBytes - len(containerLogTruncNotice) - 128
		b.tailCap = min(containerLogTailBytes, max(maxTail, 0))
	}

	b.capturedAt = ts.UTC()
	b.totalRedactedBytes += int64(len(entry))
	b.linesCaptured++
	if failed {
		b.redactionFailed = true
		b.redactionErrors++
	}

	rem := entry
	if !b.headFull {
		avail := containerLogHeadBytes - len(b.head)
		if len(rem) <= avail {
			b.head = append(b.head, rem...)
			if len(b.head) == containerLogHeadBytes {
				b.headFull = true
			}
			return redacted, failed
		}
		if avail > 0 {
			cut := rem[:avail]
			for len(cut) > 0 && !utf8.ValidString(cut) {
				cut = cut[:len(cut)-1]
			}
			b.head = append(b.head, cut...)
			rem = rem[len(cut):]
		}
		b.headFull = true
	}

	if len(rem) == 0 {
		return redacted, failed
	}
	b.truncated = true
	b.linesDropped++
	b.pushTailLocked([]byte(rem))
	return redacted, failed
}

func (b *containerLogBuffer) pushTailLocked(p []byte) {
	if b.tailCap <= 0 || len(p) == 0 {
		b.droppedBytes += int64(len(p))
		return
	}
	if len(b.tail) != b.tailCap {
		b.tail = make([]byte, b.tailCap)
	}
	if len(p) >= b.tailCap {
		b.droppedBytes += int64(b.tailLen + len(p) - b.tailCap)
		copy(b.tail, p[len(p)-b.tailCap:])
		b.tailPos = 0
		b.tailLen = b.tailCap
		return
	}
	overflow := b.tailLen + len(p) - b.tailCap
	if overflow > 0 {
		b.droppedBytes += int64(overflow)
	}
	for _, ch := range p {
		b.tail[b.tailPos] = ch
		b.tailPos = (b.tailPos + 1) % b.tailCap
		if b.tailLen < b.tailCap {
			b.tailLen++
		}
	}
}

func (b *containerLogBuffer) Snapshot() containerLogSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()

	snap := containerLogSnapshot{
		TotalRedactedBytes: b.totalRedactedBytes,
		DroppedBytes:       b.droppedBytes,
		LinesCaptured:      b.linesCaptured,
		LinesDropped:       b.linesDropped,
		Truncated:          b.truncated,
		RedactionFailed:    b.redactionFailed,
		RedactionErrors:    b.redactionErrors,
		CapturedAt:         b.capturedAt,
	}
	if snap.CapturedAt.IsZero() {
		snap.CapturedAt = time.Now().UTC()
	}
	if len(b.head) == 0 && b.tailLen == 0 {
		return snap
	}

	var out bytes.Buffer
	out.Write(b.head)
	if b.truncated {
		out.WriteString(containerLogTruncNotice)
		fmt.Fprintf(&out, "[TRUNCATION_META: dropped_bytes=%d total_redacted_bytes=%d lines_captured=%d]\n",
			b.droppedBytes, b.totalRedactedBytes, b.linesCaptured)
		if b.tailLen > 0 {
			tailBytes := make([]byte, b.tailLen)
			start := (b.tailPos - b.tailLen + b.tailCap) % b.tailCap
			first := copy(tailBytes, b.tail[start:])
			if first < b.tailLen {
				copy(tailBytes[first:], b.tail[:b.tailLen-first])
			}
			// Drop any leading partial UTF-8 continuation bytes after ring wrap.
			trimIdx := 0
			for trimIdx < len(tailBytes) && !utf8.RuneStart(tailBytes[trimIdx]) {
				trimIdx++
			}
			tailBytes = tailBytes[trimIdx:]
			out.Write(tailBytes)
		}
	}

	data := out.Bytes()
	if len(data) > maxCapturedContainerLogSize {
		data = data[:maxCapturedContainerLogSize]
		for len(data) > 0 && !utf8.Valid(data) {
			data = data[:len(data)-1]
		}
	}
	snap.Data = make([]byte, len(data))
	copy(snap.Data, data)
	return snap
}

func (b *containerLogBuffer) Bytes() []byte {
	return b.Snapshot().Data
}

func (m *Manager) buildDiagnosticSummary(
	job Job,
	status string,
	fc string,
	waitRes runtime.WaitResult,
	reason string,
	recoverySource string,
	logSnap containerLogSnapshot,
	logCapturedBytes int,
	partialSaved int,
	partialSkipped int,
	partialAborted bool,
) diagnosticSummary {
	redactedReason, reasonFailed := safeRedactText(m.cfg.LogRedactor, reason, 1024, reasonRedactionFailedMarker)
	if redactedReason == "" {
		redactedReason = "worker execution terminated abnormally"
	}
	redFailed := logSnap.RedactionFailed || reasonFailed
	redErrs := logSnap.RedactionErrors
	if reasonFailed {
		redErrs++
	}
	capturedAt := logSnap.CapturedAt
	if capturedAt.IsZero() && m.svc != nil {
		capturedAt = m.svc.Now()
	}
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}
	effFC := strings.TrimSpace(fc)
	if effFC == "" {
		effFC = FailureWorkerCrash
	}
	return diagnosticSummary{
		ExecutionID:             job.ID,
		AttemptNumber:           job.AttemptNumber,
		Status:                  status,
		FailureClassification:   effFC,
		ExitCode:                waitRes.ExitCode,
		OOMKilled:               waitRes.OOMKilled,
		TimedOut:                status == StatusTimedOut || waitRes.TimedOut,
		Reason:                  redactedReason,
		RecoverySource:          recoverySource,
		CapturedAt:              capturedAt.UTC(),
		LogBytesTotal:           logSnap.TotalRedactedBytes,
		LogBytesCaptured:        logCapturedBytes,
		LogBytesDropped:         logSnap.DroppedBytes,
		LogLinesCaptured:        logSnap.LinesCaptured,
		LogLinesDropped:         logSnap.LinesDropped,
		LogTruncated:            logSnap.Truncated || (len(logSnap.Data) > 0 && logCapturedBytes < len(logSnap.Data)),
		RedactionFailed:         redFailed,
		RedactionErrors:         redErrs,
		PartialArtifactsSaved:   partialSaved,
		PartialArtifactsSkipped: partialSkipped,
		PartialRecoveryAborted:  partialAborted,
	}
}

type stagedCrashArtifact struct {
	spec   WorkerArtifactSpec
	staged evidence.StagedBlob
}

func isSkippablePartialArtifactRel(rel string) bool {
	if rel == "heartbeat.json" || rel == "result.json" {
		return true
	}
	if strings.HasPrefix(rel, "live/") || strings.HasPrefix(rel, "ipc/") || strings.HasPrefix(rel, hostLogsPrefix) {
		return true
	}
	base := strings.ToLower(path.Base(rel))
	if strings.HasPrefix(base, ".") {
		return true
	}
	for _, suf := range []string{".tmp", ".part", ".partial", ".lock", ".swp"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

func (m *Manager) recoverPartialWorkspaceArtifacts(
	ctx context.Context,
	job Job,
	outDir string,
	maxArtifacts int,
	maxBytes int64,
	stageFn func(rel, evType, mimeType string, rc io.Reader) (evidence.StagedBlob, error),
) (recovered []stagedCrashArtifact, usedBytes int64, skipped int, aborted bool) {
	if strings.TrimSpace(outDir) == "" || maxArtifacts <= 0 || maxBytes <= 0 {
		return nil, 0, 0, false
	}
	info, err := os.Lstat(outDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, 0, false
		}
		return nil, 0, 0, true
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, 0, 0, true
	}
	if scanErr := ValidateWorkspaceTreeNoSymlink(outDir, m.cfg.MaxArtifacts); scanErr != nil {
		m.logger.Warn("partial_evidence_recovery_aborted",
			slog.String("execution_id", job.ID),
			slog.String("error", scanErr.Error()),
		)
		return nil, 0, 0, true
	}

	root, err := os.OpenRoot(outDir)
	if err != nil {
		return nil, 0, 0, true
	}
	var relPaths []string
	var counts workspaceWalkCounters
	walkErr := collectRootFiles(root, "", &relPaths, &counts, m.cfg.MaxArtifacts)
	_ = root.Close()
	if walkErr != nil {
		m.logger.Warn("partial_evidence_recovery_aborted",
			slog.String("execution_id", job.ID),
			slog.String("error", walkErr.Error()),
		)
		return nil, 0, 0, true
	}

	for _, rel := range relPaths {
		if ctx.Err() != nil {
			aborted = true
			break
		}
		if isSkippablePartialArtifactRel(rel) {
			continue
		}
		if len(recovered) >= maxArtifacts || usedBytes >= maxBytes {
			skipped++
			continue
		}
		fileLimit := m.cfg.MaxArtifactBytes
		rem := maxBytes - usedBytes
		if rem < fileLimit {
			fileLimit = rem
		}
		if fileLimit <= 0 {
			skipped++
			continue
		}
		rc, _, openErr := OpenWorkspaceReadCloserNoSymlink(outDir, rel, fileLimit)
		if openErr != nil {
			skipped++
			continue
		}
		evType, mimeType := classifyArtifactMeta(rel)
		staged, stErr := stageFn(rel, evType, mimeType, rc)
		_ = rc.Close()
		if stErr != nil {
			skipped++
			continue
		}
		usedBytes += staged.SizeBytes
		recovered = append(recovered, stagedCrashArtifact{
			spec: WorkerArtifactSpec{
				EvidenceType: staged.EvidenceType,
				RelativePath: rel,
				MimeType:     staged.MimeType,
			},
			staged: staged,
		})
	}
	return recovered, usedBytes, skipped, aborted
}

func (m *Manager) ingestCompletedWorkspace(job Job, workerID, outDir string, logSnap containerLogSnapshot) {
	ingestCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	failWithCrashEvidence := func(fc, msg, reasonKey string) {
		m.finalizeTerminalTransition(job.ID, StatusFailed, fc, msg, reasonKey)
		if curAfter, gErr := m.svc.GetByID(context.Background(), job.ID); gErr == nil && curAfter.Status != StatusCompleted {
			_, _ = m.attachHostCrashEvidence(ingestCtx, curAfter, runtime.WaitResult{ExitCode: 0}, logSnap, outDir, fc, msg, "completed_workspace_fallback:"+reasonKey)
		}
	}

	// Validate workspace directory tree without buffering artifact file contents.
	if scanErr := ValidateWorkspaceTreeNoSymlink(outDir, m.cfg.MaxArtifacts); scanErr != nil {
		fc := FailureWorkerCrash
		msg := "worker output workspace validation failed"
		if errors.Is(scanErr, ErrWorkspaceSecurity) {
			fc = FailureScopeViolation
			msg = "unsafe symlink or path traversal rejected in worker output workspace"
		}
		failWithCrashEvidence(fc, msg, "unsafe_workspace")
		return
	}

	rawResult, found, resErr := ReadWorkerResultBytes(outDir, m.cfg.MaxResultBytes)
	if resErr != nil {
		fc := FailureWorkerCrash
		msg := "failed to read worker result.json"
		if errors.Is(resErr, ErrWorkspaceSecurity) {
			fc = FailureScopeViolation
			msg = "unsafe symlink or path violation on result.json"
		}
		failWithCrashEvidence(fc, msg, "unsafe_result_file")
		return
	}
	if !found {
		failWithCrashEvidence(FailureWorkerCrash, "worker exited cleanly without emitting /work/out/result.json", "missing_result_file")
		return
	}

	// Explicit contract dispatch: schema_version="1.2" routes strictly to InventoryIngestor;
	// contract 1.0/1.1 continue through the existing untouched ingestion pipeline.
	var versionProbe struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(rawResult, &versionProbe); err == nil && versionProbe.SchemaVersion == WorkerResultSchemaVersionV1_2 {
		m.ingestCompletedInventoryWorkspace(ingestCtx, job, workerID, outDir, rawResult, logSnap)
		return
	}

	payload, _, _, parseErr := ParseStrictWorkerResult(bytes.NewReader(rawResult), m.cfg.MaxResultBytes, m.cfg.MaxArtifacts)
	if parseErr != nil {
		failWithCrashEvidence(FailureWorkerCrash, "worker emitted invalid worker-result.v1 payload", "invalid_result_schema")
		return
	}

	minted, err := m.svc.IssueWorkerTokenForActiveJob(ingestCtx, job.ID, workerID)
	if err != nil {
		failWithCrashEvidence(FailureWorkerCrash, "failed to issue internal worker ingestion token", "token_issue_failed")
		return
	}
	if m.svc.workerTokenIssuer == nil || m.svc.workerTokenIssuer.Verifier() == nil {
		failWithCrashEvidence(FailureWorkerCrash, "worker token verifier not configured", "token_verifier_missing")
		return
	}
	claims, err := m.svc.workerTokenIssuer.Verifier().ParseAndVerify(minted.Token, m.svc.Now())
	if err != nil {
		failWithCrashEvidence(FailureWorkerCrash, "failed to verify worker ingestion token", "token_verify_failed")
		return
	}

	var totalStagedBytes int64
	stagedCount := 0
	for _, art := range payload.Artifacts {
		if art.RelativePath == hostContainerLogRelPath || art.RelativePath == hostDiagnosticSummaryRelPath || strings.HasPrefix(art.RelativePath, hostLogsPrefix) {
			if m.svc.blobStore != nil {
				_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
			}
			failWithCrashEvidence(FailureScopeViolation, "worker artifact path collides with host diagnostic log path", "artifact_path_reserved")
			return
		}

		rc, _, openErr := OpenWorkspaceReadCloserNoSymlink(outDir, art.RelativePath, m.cfg.MaxArtifactBytes)
		if openErr != nil {
			if m.svc.blobStore != nil {
				_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
			}
			fc := FailureWorkerCrash
			msg := "declared worker artifact missing or unreadable"
			if errors.Is(openErr, ErrWorkspaceSecurity) {
				fc = FailureScopeViolation
				msg = "unsafe symlink rejected while reading evidence artifact"
			} else if errors.Is(openErr, ErrValidation) {
				msg = "declared worker artifact exceeds size limit"
			}
			failWithCrashEvidence(fc, msg, "artifact_read_failed")
			return
		}

		stagedItem, stErr := m.svc.StageWorkerEvidence(ingestCtx, claims, art.RelativePath, art.EvidenceType, art.MimeType, "", rc)
		_ = rc.Close()
		if stErr != nil {
			if m.svc.blobStore != nil {
				_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
			}
			fc, msg := classifyEvidenceStageFailure(stErr)
			if errors.Is(stErr, evidence.ErrExecutionQuotaExceeded) {
				m.finalizeTerminalTransition(job.ID, StatusFailed, fc, msg, "evidence_quota_exceeded")
				return
			}
			failWithCrashEvidence(fc, msg, "evidence_stage_failed")
			return
		}
		totalStagedBytes += stagedItem.SizeBytes
		stagedCount++
		if m.cfg.MaxExecutionBytes > 0 && totalStagedBytes > m.cfg.MaxExecutionBytes {
			if m.svc.blobStore != nil {
				_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
			}
			m.finalizeTerminalTransition(job.ID, StatusFailed, FailureWorkerCrash, "execution aggregate evidence quota exceeded", "evidence_quota_exceeded")
			return
		}
	}

	resultBody := rawResult
	var hostSCARes *sca.ScanResult
	var hostASTRecords []astFindingContextRecord
	if job.WorkerType == WorkerSourceAudit && job.Module == ModuleSourceAudit {
		execWorkDir := filepath.Dir(outDir)
		repoDir := filepath.Join(execWorkDir, "repo")
		var scaRaw []byte
		hostSCARes, scaRaw = loadOrRunHostSCAReport(m, execWorkDir, repoDir)
		if len(scaRaw) > 0 && stagedCount < m.cfg.MaxArtifacts {
			if _, stErr := m.svc.StageWorkerEvidence(ingestCtx, claims, hostSCAReportRelPath, evidence.TypeStaticScanJSON, "application/json", "", bytes.NewReader(scaRaw)); stErr == nil {
				payload.Artifacts = append(payload.Artifacts, WorkerArtifactSpec{
					EvidenceType: evidence.TypeStaticScanJSON,
					RelativePath: hostSCAReportRelPath,
					MimeType:     "application/json",
				})
				stagedCount++
				if patched, mErr := json.Marshal(payload); mErr == nil {
					resultBody = patched
				}
			}
		}
		var astRaw []byte
		astRaw, hostASTRecords = buildHostASTContextArtifact(repoDir, payload.Items)
		if len(astRaw) > 0 && stagedCount < m.cfg.MaxArtifacts {
			if _, stErr := m.svc.StageWorkerEvidence(ingestCtx, claims, hostASTContextRelPath, evidence.TypeStaticScanJSON, "application/json", "", bytes.NewReader(astRaw)); stErr == nil {
				payload.Artifacts = append(payload.Artifacts, WorkerArtifactSpec{
					EvidenceType: evidence.TypeStaticScanJSON,
					RelativePath: hostASTContextRelPath,
					MimeType:     "application/json",
				})
				stagedCount++
				if patched, mErr := json.Marshal(payload); mErr == nil {
					resultBody = patched
				}
			}
		}
	}

	containerLogs := logSnap.Data
	if len(containerLogs) > 0 && stagedCount < m.cfg.MaxArtifacts {
		boundedLog := trimContainerLogForQuota(containerLogs, m.cfg.MaxArtifactBytes, m.cfg.MaxExecutionBytes-totalStagedBytes)
		if len(boundedLog) > 0 {
			if _, stErr := m.svc.StageWorkerEvidence(ingestCtx, claims, hostContainerLogRelPath, evidence.TypeExecutionLog, "text/plain", "", bytes.NewReader(boundedLog)); stErr == nil {
				payload.Artifacts = append(payload.Artifacts, WorkerArtifactSpec{
					EvidenceType: evidence.TypeExecutionLog,
					RelativePath: hostContainerLogRelPath,
					MimeType:     "text/plain",
				})
				if patched, mErr := json.Marshal(payload); mErr == nil {
					resultBody = patched
				}
			}
		}
	}

	if ingestOut, ingestErr := m.svc.IngestWorkerResult(ingestCtx, claims, bytes.NewReader(resultBody)); ingestErr != nil {
		if m.svc.blobStore != nil {
			_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
		}
		if errors.Is(ingestErr, ErrFindingsPersistenceFailed) {
			failWithCrashEvidence(FailureWorkerCrash, "findings persistence failed; execution not marked completed", "findings_persistence_failed")
		} else if !errors.Is(ingestErr, ErrScopeViolation) {
			failWithCrashEvidence(FailureWorkerCrash, "worker result ingestion failed", "result_ingest_failed")
		} else if curAfter, gErr := m.svc.GetByID(context.Background(), job.ID); gErr == nil && curAfter.Status != StatusCompleted {
			_, _ = m.attachHostCrashEvidence(ingestCtx, curAfter, runtime.WaitResult{ExitCode: 0}, logSnap, outDir, FailureScopeViolation, "scope violation during result ingestion", "result_ingest_scope_violation")
		}
	} else {
		// ZAP, Nuclei, and Source Audit findings are now persisted atomically inside
		// IngestWorkerResult's PostgreSQL transaction so persistence failure rolls back
		// Completed status instead of emitting a warning-only success.
		m.logger.Info("worker_result_ingested_atomically",
			slog.String("execution_id", job.ID),
			slog.String("worker_type", job.WorkerType),
			slog.String("result_id", ingestOut.Result.ID),
			slog.Int("evidence_count", ingestOut.EvidenceCount),
		)
		if job.WorkerType == WorkerSourceAudit && job.Module == ModuleSourceAudit {
			persistHostSideSCAAndAST(ingestCtx, m, job, ingestOut.Result.ID, hostSCARes, hostASTRecords)
		}
	}
}

func (m *Manager) ingestCompletedInventoryWorkspace(
	ingestCtx context.Context,
	job Job,
	workerID, outDir string,
	rawResult []byte,
	logSnap containerLogSnapshot,
) {
	failWithCrashEvidence := func(fc, msg, reasonKey string) {
		m.finalizeTerminalTransition(job.ID, StatusFailed, fc, msg, reasonKey)
		if curAfter, gErr := m.svc.GetByID(context.Background(), job.ID); gErr == nil && curAfter.Status != StatusCompleted {
			_, _ = m.attachHostCrashEvidence(ingestCtx, curAfter, runtime.WaitResult{ExitCode: 0}, logSnap, outDir, fc, msg, "inventory_workspace_fallback:"+reasonKey)
		}
		// Ensure exploration reflects failure without creating any receipt.
		if m.svc != nil && m.svc.db != nil {
			_, _ = m.svc.db.ExecContext(context.WithoutCancel(ingestCtx), `
				UPDATE explorations
				   SET status = 'FAILED', finished_at = COALESCE(finished_at, NOW())
				 WHERE execution_job_id = $1::uuid AND project_id = $2::uuid
				   AND status IN ('QUEUED', 'RUNNING')`, job.ID, job.ProjectID)
		}
	}

	if m.inventoryIngestor == nil || m.svc == nil || m.svc.db == nil {
		failWithCrashEvidence(FailureWorkerCrash, "inventory ingestor not configured for contract 1.2", "inventory_ingestor_missing")
		return
	}
	if job.Module != ModuleExploration {
		failWithCrashEvidence(FailureScopeViolation, "contract 1.2 requires exploration module", "invalid_contract_module")
		return
	}
	if strings.TrimSpace(job.VerifiedPlanHash) == "" {
		failWithCrashEvidence(FailureScopeViolation, "contract 1.2 requires approved verified_plan_hash", "missing_verified_plan_hash")
		return
	}

	parsed, parseErr := ParseWorkerResultV1_2(bytes.NewReader(rawResult), m.cfg.MaxResultBytes)
	if parseErr != nil {
		failWithCrashEvidence(FailureWorkerCrash, "worker emitted invalid worker-result.v1.2 payload", "invalid_result_v12_schema")
		return
	}
	if !strings.EqualFold(parsed.ExecutionID, job.ID) {
		failWithCrashEvidence(FailureScopeViolation, "worker-result.v1.2 execution_id does not match claimed job", "execution_id_mismatch")
		return
	}

	// Verify job is bound to an approved exploration record matching manifest project, target, exploration, and generation.
	var dbExpID, dbTargetID string
	var dbGen int64
	if err := m.svc.db.QueryRowContext(ingestCtx, `
		SELECT id::text, target_id::text, inventory_generation
		  FROM explorations
		 WHERE execution_job_id = $1::uuid AND project_id = $2::uuid`,
		job.ID, job.ProjectID,
	).Scan(&dbExpID, &dbTargetID, &dbGen); err != nil {
		failWithCrashEvidence(FailureScopeViolation, "no exploration bound to contract 1.2 execution job", "exploration_binding_missing")
		return
	}
	dm := parsed.DiscoveryMetadata
	if !strings.EqualFold(dm.ProjectID, job.ProjectID) ||
		!strings.EqualFold(dm.TargetID, dbTargetID) ||
		!strings.EqualFold(dm.ExplorationID, dbExpID) ||
		dm.InventoryGeneration != dbGen {
		failWithCrashEvidence(FailureScopeViolation, "contract 1.2 manifest does not match approved exploration binding", "exploration_binding_mismatch")
		return
	}

	// Guard against cancelled/timed-out job transitions overwriting terminal state.
	curJob, curErr := m.svc.GetByID(ingestCtx, job.ID)
	if curErr != nil {
		return
	}
	if curJob.Status != StatusRunning && curJob.Status != StatusCompleted {
		m.logger.Info("skipping_inventory_ingest_for_terminal_job",
			slog.String("execution_id", job.ID),
			slog.String("status", curJob.Status),
		)
		return
	}

	// Open declared JSONL artifact without following symlinks and fail closed if missing/oversized.
	art := parsed.InventoryArtifact
	rc, _, openErr := OpenWorkspaceReadCloserNoSymlink(outDir, art.RelativePath, MaxInventoryJSONLBytes)
	if openErr != nil {
		fc := FailureWorkerCrash
		msg := "declared inventory JSONL artifact missing or unreadable"
		if errors.Is(openErr, ErrWorkspaceSecurity) {
			fc = FailureScopeViolation
			msg = "unsafe symlink rejected while reading inventory JSONL artifact"
		}
		failWithCrashEvidence(fc, msg, "inventory_artifact_read_failed")
		return
	}
	defer func() { _ = rc.Close() }()

	// Map contract 1.2 outcome to execution_results.outcome CHECK ('Passed','Failed','Skipped','Error') — never insert 'Blocked'.
	var (
		dbOutcome      string
		expStatus      string
		finalJobStatus = StatusCompleted
		blockedReason  *string
	)
	switch parsed.Outcome {
	case "Blocked":
		dbOutcome = "Failed"
		expStatus = "BLOCKED"
		finalJobStatus = StatusFailed
		blockedReason = parsed.BlockedReason
	case "Failed":
		dbOutcome = "Failed"
		expStatus = "FAILED"
		finalJobStatus = StatusFailed
	case "Error":
		dbOutcome = "Error"
		expStatus = "FAILED"
		finalJobStatus = StatusFailed
	case "Skipped":
		dbOutcome = "Skipped"
		expStatus = "COMPLETED"
	default:
		dbOutcome = "Passed"
		expStatus = "COMPLETED"
	}

	summaryMetrics := map[string]any{
		"schema_version":          parsed.SchemaVersion,
		"discovery_mode":          dm.DiscoveryMode,
		"inventory_generation":    dm.InventoryGeneration,
		"is_partial":              parsed.IsPartial,
		"pages_visited":           dm.BudgetStats.PagesVisited,
		"elements_discovered":     dm.BudgetStats.ElementsDiscovered,
		"elements_out_of_scope":   dm.BudgetStats.ElementsOutOfScope,
		"warnings_count":          len(parsed.Warnings),
		"inventory_artifact_path": art.RelativePath,
	}
	metricsJSON, _ := json.Marshal(summaryMetrics)

	// Upsert idempotent execution_results row (required FK for evidence); receipt is NOT created until Ingest succeeds.
	var execResultID string
	if err := m.svc.db.QueryRowContext(ingestCtx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
		VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5)
		ON CONFLICT (execution_job_id) DO UPDATE SET
			outcome = EXCLUDED.outcome,
			summary_metrics = EXCLUDED.summary_metrics,
			duration_ms = EXCLUDED.duration_ms
		RETURNING id::text`,
		job.ProjectID, job.ID, dbOutcome, string(metricsJSON), parsed.DurationMs,
	).Scan(&execResultID); err != nil {
		failWithCrashEvidence(FailureWorkerCrash, "failed to persist execution_results for contract 1.2", "execution_result_upsert_failed")
		return
	}

	attemptNum := job.AttemptNumber
	if attemptNum < 1 {
		attemptNum = 1
	} else if attemptNum > 2 {
		attemptNum = 2
	}

	// Execute full A4.4/A4.5 verified ingestion (digest/size verify -> Stage -> Reserve -> Promote -> OpenVerified -> TX-B + Receipt).
	ingestOut, ingErr := m.inventoryIngestor.Ingest(ingestCtx, InventoryIngestInput{
		ProjectID:         job.ProjectID,
		TargetID:          dbTargetID,
		ExplorationID:     dbExpID,
		ExecutionJobID:    job.ID,
		ExecutionResultID: execResultID,
		AttemptNumber:     attemptNum,
		Result:            parsed,
		ArtifactReader:    rc,
	})
	if ingErr != nil {
		fc := FailureWorkerCrash
		if errors.Is(ingErr, ErrInventoryTenantMismatch) {
			fc = FailureScopeViolation
		}
		failWithCrashEvidence(fc, "contract 1.2 inventory ingestion failed: "+ingErr.Error(), "inventory_ingest_failed")
		return
	}

	expSummary := fmt.Sprintf("Comprehensive discovery gen=%d pages=%d elements=%d partial=%t",
		dm.InventoryGeneration, dm.BudgetStats.PagesVisited, dm.BudgetStats.ElementsDiscovered, parsed.IsPartial)
	_, _ = m.svc.db.ExecContext(ingestCtx, `
		UPDATE explorations
		   SET status = $2,
		       pages_visited = $3,
		       summary = $4,
		       blocked_reason = $5,
		       finished_at = COALESCE(finished_at, NOW())
		 WHERE id = $1::uuid AND project_id = $6::uuid`,
		dbExpID, expStatus, dm.BudgetStats.PagesVisited, expSummary, blockedReason, job.ProjectID,
	)

	if curJob.Status == StatusRunning {
		if _, tErr := m.svc.Transition(ingestCtx, job.ID, StatusCollecting, TransitionOptions{
			Reason: "inventory_v12_collecting",
		}); tErr == nil {
			curJob.Status = StatusCollecting
		}
	}
	if curJob.Status == StatusCollecting || curJob.Status == StatusAnalyzing || curJob.Status == StatusRunning {
		if finalJobStatus == StatusCompleted {
			_, _ = m.svc.Transition(ingestCtx, job.ID, StatusCompleted, TransitionOptions{
				Reason: "inventory_v12_ingested",
			})
		} else {
			fc := FailureWorkerCrash
			if parsed.FailureClassification != nil && *parsed.FailureClassification != "" {
				fc = *parsed.FailureClassification
			}
			msg := "comprehensive discovery finished with non-passing outcome"
			if blockedReason != nil && *blockedReason != "" {
				msg = *blockedReason
			}
			m.finalizeTerminalTransition(job.ID, StatusFailed, fc, msg, "inventory_v12_non_passing")
		}
	}

	m.logger.Info("inventory_v12_ingested",
		slog.String("execution_id", job.ID),
		slog.String("exploration_id", dbExpID),
		slog.String("worker_id", workerID),
		slog.String("receipt_id", ingestOut.ReceiptID),
		slog.String("status", ingestOut.Status),
		slog.Bool("idempotent", ingestOut.Idempotent),
		slog.Int("pages_upserted", ingestOut.PagesUpserted),
		slog.Int("elements_upserted", ingestOut.ElementsUpserted),
	)
}

func (m *Manager) ingestFailureDiagnostics(
	job Job,
	workerID string,
	targetStatus string,
	fc string,
	msg string,
	logSnap containerLogSnapshot,
	outDir string,
	waitRes runtime.WaitResult,
	recoverySource string,
) bool {
	if m.svc == nil || m.svc.blobStore == nil || m.svc.evidenceRepo == nil || m.svc.workerTokenIssuer == nil || m.svc.workerTokenIssuer.Verifier() == nil {
		return false
	}
	if targetStatus != StatusFailed && targetStatus != StatusTimedOut {
		return false
	}

	diagCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	minted, err := m.svc.IssueWorkerTokenForActiveJob(diagCtx, job.ID, workerID)
	if err != nil {
		return false
	}
	claims, err := m.svc.workerTokenIssuer.Verifier().ParseAndVerify(minted.Token, m.svc.Now())
	if err != nil {
		return false
	}

	effectiveFC := strings.TrimSpace(fc)
	if targetStatus == StatusTimedOut {
		effectiveFC = FailureTimeout
	} else if effectiveFC == "" || effectiveFC == FailureCancelled || effectiveFC == FailureAssertion || !IsValidFailureClassification(effectiveFC) {
		effectiveFC = FailureWorkerCrash
	}
	redactedMsg, _ := safeRedactText(m.cfg.LogRedactor, msg, 1024, reasonRedactionFailedMarker)
	if redactedMsg == "" {
		redactedMsg = "worker execution terminated abnormally"
	}

	// Reserve budget/slots for host diagnostic summary and redacted container log.
	reserveSlots := 1
	if len(logSnap.Data) > 0 {
		reserveSlots = 2
	}
	const diagSummaryReserveBytes int64 = 4096
	maxPartialArtifacts := max(m.cfg.MaxArtifacts-reserveSlots, 0)
	maxPartialBytes := max(m.cfg.MaxExecutionBytes-diagSummaryReserveBytes, 0)
	if len(logSnap.Data) > 0 {
		logReserve := min(int64(len(logSnap.Data)), m.cfg.MaxArtifactBytes)
		if maxPartialBytes > logReserve {
			maxPartialBytes -= logReserve
		} else {
			maxPartialBytes = 0
		}
	}

	artifacts := make([]WorkerArtifactSpec, 0, 4)
	var usedBytes int64

	recovered, recBytes, recSkipped, recAborted := m.recoverPartialWorkspaceArtifacts(
		diagCtx, job, outDir, maxPartialArtifacts, maxPartialBytes,
		func(rel, evType, mimeType string, rc io.Reader) (evidence.StagedBlob, error) {
			return m.svc.StageWorkerEvidence(diagCtx, claims, rel, evType, mimeType, "", rc)
		},
	)
	for _, r := range recovered {
		artifacts = append(artifacts, r.spec)
	}
	usedBytes += recBytes

	logCapturedBytes := 0
	if len(logSnap.Data) > 0 && len(artifacts) < m.cfg.MaxArtifacts {
		logBudget := max(m.cfg.MaxExecutionBytes-usedBytes-diagSummaryReserveBytes, 0)
		boundedLog := trimContainerLogForQuota(logSnap.Data, m.cfg.MaxArtifactBytes, logBudget)
		if len(boundedLog) > 0 {
			if stLog, stErr := m.svc.StageWorkerEvidence(diagCtx, claims, hostContainerLogRelPath, evidence.TypeExecutionLog, "text/plain", "", bytes.NewReader(boundedLog)); stErr == nil {
				logCapturedBytes = int(stLog.SizeBytes)
				artifacts = append(artifacts, WorkerArtifactSpec{
					EvidenceType: evidence.TypeExecutionLog,
					RelativePath: hostContainerLogRelPath,
					MimeType:     "text/plain",
				})
			}
		}
	}

	if len(artifacts) < m.cfg.MaxArtifacts {
		summary := m.buildDiagnosticSummary(job, targetStatus, effectiveFC, waitRes, msg, recoverySource, logSnap, logCapturedBytes, len(recovered), recSkipped, recAborted)
		if summaryRaw, mErr := json.Marshal(summary); mErr == nil {
			if _, stErr := m.svc.StageWorkerEvidence(diagCtx, claims, hostDiagnosticSummaryRelPath, evidence.TypeExecutionLog, "application/json", "", bytes.NewReader(summaryRaw)); stErr == nil {
				artifacts = append(artifacts, WorkerArtifactSpec{
					EvidenceType: evidence.TypeExecutionLog,
					RelativePath: hostDiagnosticSummaryRelPath,
					MimeType:     "application/json",
				})
			}
		}
	}

	var durationMs int64
	if job.StartedAt != nil {
		d := m.svc.Now().Sub(*job.StartedAt).Milliseconds()
		if d > 0 {
			durationMs = d
		}
	}

	diagPayload := WorkerResultPayload{
		SchemaVersion:         "1.0",
		ExecutionID:           job.ID,
		Outcome:               "Error",
		FailureClassification: &effectiveFC,
		ErrorDetail:           &redactedMsg,
		DurationMs:            durationMs,
		Metrics: map[string]any{
			"exit_code":         waitRes.ExitCode,
			"oom_killed":        waitRes.OOMKilled,
			"timed_out":         targetStatus == StatusTimedOut,
			"log_truncated":     logSnap.Truncated,
			"redaction_failed":  logSnap.RedactionFailed,
			"partial_recovered": len(recovered),
			"partial_skipped":   recSkipped,
			"partial_aborted":   recAborted,
			"recovery_source":   recoverySource,
		},
		Items:     []json.RawMessage{},
		Artifacts: artifacts,
	}
	rawDiag, err := json.Marshal(diagPayload)
	if err != nil {
		_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
		return false
	}

	if _, err := m.svc.IngestWorkerResult(diagCtx, claims, bytes.NewReader(rawDiag)); err != nil {
		_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
		cur, getErr := m.svc.GetByID(context.Background(), job.ID)
		return getErr == nil && IsTerminal(cur.Status) && cur.Status == StatusCompleted
	}
	return true
}

// attachHostCrashEvidence idempotently persists redacted container logs, diagnostic-summary.json,
// and valid partial workspace artifacts without mutating execution_jobs.status, target_contacted,
// or approval governance. Refuses StatusCompleted jobs so completed evidence is never altered.
func (m *Manager) attachHostCrashEvidence(
	ctx context.Context,
	job Job,
	waitRes runtime.WaitResult,
	logSnap containerLogSnapshot,
	outDir string,
	fc string,
	reason string,
	recoverySource string,
) (bool, error) {
	if m.svc == nil || m.svc.db == nil || m.svc.blobStore == nil || m.svc.evidenceRepo == nil {
		return false, nil
	}
	if job.Status == StatusCompleted {
		return false, nil
	}

	attCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	// Stage valid partial artifacts, container stdio log, and diagnostic summary using BlobStore
	// directly so already-cancelled/failed/reaped jobs never require issuing a worker token.
	reserveSlots := 1
	if len(logSnap.Data) > 0 {
		reserveSlots = 2
	}
	const diagSummaryReserveBytes int64 = 4096
	maxPartialArtifacts := max(m.cfg.MaxArtifacts-reserveSlots, 0)
	maxPartialBytes := max(m.cfg.MaxExecutionBytes-diagSummaryReserveBytes, 0)
	if len(logSnap.Data) > 0 {
		logReserve := min(int64(len(logSnap.Data)), m.cfg.MaxArtifactBytes)
		if maxPartialBytes > logReserve {
			maxPartialBytes -= logReserve
		} else {
			maxPartialBytes = 0
		}
	}

	pending := make([]stagedCrashArtifact, 0, 4)
	var usedBytes int64
	recovered, recBytes, recSkipped, recAborted := m.recoverPartialWorkspaceArtifacts(
		attCtx, job, outDir, maxPartialArtifacts, maxPartialBytes,
		func(rel, evType, mimeType string, rc io.Reader) (evidence.StagedBlob, error) {
			return m.svc.blobStore.Stage(attCtx, job.ProjectID, job.ID, rel, evType, mimeType, "", m.cfg.MaxArtifactBytes, rc)
		},
	)
	pending = append(pending, recovered...)
	usedBytes += recBytes

	logCapturedBytes := 0
	if len(logSnap.Data) > 0 && len(pending) < m.cfg.MaxArtifacts {
		logBudget := max(m.cfg.MaxExecutionBytes-usedBytes-diagSummaryReserveBytes, 0)
		boundedLog := trimContainerLogForQuota(logSnap.Data, m.cfg.MaxArtifactBytes, logBudget)
		if len(boundedLog) > 0 {
			if stLog, stErr := m.svc.blobStore.Stage(attCtx, job.ProjectID, job.ID, hostContainerLogRelPath, evidence.TypeExecutionLog, "text/plain", "", m.cfg.MaxArtifactBytes, bytes.NewReader(boundedLog)); stErr == nil {
				logCapturedBytes = int(stLog.SizeBytes)
				pending = append(pending, stagedCrashArtifact{
					spec: WorkerArtifactSpec{
						EvidenceType: evidence.TypeExecutionLog,
						RelativePath: hostContainerLogRelPath,
						MimeType:     "text/plain",
					},
					staged: stLog,
				})
			}
		}
	}

	summary := m.buildDiagnosticSummary(job, job.Status, fc, waitRes, reason, recoverySource, logSnap, logCapturedBytes, len(recovered), recSkipped, recAborted)
	if summaryRaw, mErr := json.Marshal(summary); mErr == nil && len(pending) < m.cfg.MaxArtifacts {
		if stSum, stErr := m.svc.blobStore.Stage(attCtx, job.ProjectID, job.ID, hostDiagnosticSummaryRelPath, evidence.TypeExecutionLog, "application/json", "", m.cfg.MaxArtifactBytes, bytes.NewReader(summaryRaw)); stErr == nil {
			pending = append(pending, stagedCrashArtifact{
				spec: WorkerArtifactSpec{
					EvidenceType: evidence.TypeExecutionLog,
					RelativePath: hostDiagnosticSummaryRelPath,
					MimeType:     "application/json",
				},
				staged: stSum,
			})
		}
	}

	if len(pending) == 0 {
		return false, nil
	}
	defer func() {
		_ = m.svc.blobStore.DeleteStagedExecution(context.Background(), job.ProjectID, job.ID)
	}()

	tx, err := m.svc.db.BeginTx(attCtx, nil)
	if err != nil {
		return false, fmt.Errorf("begin crash evidence tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var curStatus string
	if err := tx.QueryRowContext(attCtx, `
SELECT status
FROM execution_jobs
WHERE id = $1::uuid AND project_id = $2::uuid
FOR UPDATE`, job.ID, job.ProjectID).Scan(&curStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("lock execution_job for crash evidence: %w", err)
	}
	if curStatus == StatusCompleted {
		return false, nil
	}

	var durationMs int64
	if job.StartedAt != nil {
		d := m.svc.Now().Sub(*job.StartedAt).Milliseconds()
		if d > 0 {
			durationMs = d
		}
	}
	summaryMetrics, _ := json.Marshal(map[string]any{
		"exit_code":         waitRes.ExitCode,
		"oom_killed":        waitRes.OOMKilled,
		"timed_out":         summary.TimedOut,
		"log_truncated":     summary.LogTruncated,
		"redaction_failed":  summary.RedactionFailed,
		"partial_recovered": len(recovered),
		"partial_skipped":   recSkipped,
		"partial_aborted":   recAborted,
		"recovery_source":   recoverySource,
	})

	createdResult := false
	var resID string
	err = tx.QueryRowContext(attCtx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, ai_summary, duration_ms)
VALUES ($1::uuid, $2::uuid, 'Error', $3::jsonb, '', $4)
ON CONFLICT (execution_job_id) DO NOTHING
RETURNING id::text`,
		job.ProjectID, job.ID, string(summaryMetrics), durationMs,
	).Scan(&resID)
	if err == nil {
		createdResult = true
	} else if errors.Is(err, sql.ErrNoRows) {
		if err := tx.QueryRowContext(attCtx, `
SELECT id::text
FROM execution_results
WHERE execution_job_id = $1::uuid AND project_id = $2::uuid`,
			job.ID, job.ProjectID,
		).Scan(&resID); err != nil {
			return false, fmt.Errorf("select existing execution_results: %w", err)
		}
	} else {
		return false, fmt.Errorf("upsert execution_results for crash evidence: %w", err)
	}

	existingByFile := make(map[string]struct{})
	existingByStorage := make(map[string]struct{})
	rows, qErr := tx.QueryContext(attCtx, `
SELECT file_name, storage_path
FROM evidence
WHERE execution_result_id = $1::uuid AND project_id = $2::uuid`,
		resID, job.ProjectID,
	)
	if qErr != nil {
		return false, fmt.Errorf("query existing crash evidence: %w", qErr)
	}
	for rows.Next() {
		var fn, sp string
		if sErr := rows.Scan(&fn, &sp); sErr != nil {
			_ = rows.Close()
			return false, sErr
		}
		existingByFile[fn] = struct{}{}
		existingByStorage[sp] = struct{}{}
	}
	if err := rows.Close(); err != nil {
		return false, err
	}

	inserted := 0
	for _, item := range pending {
		isHostLog := strings.HasPrefix(item.spec.RelativePath, hostLogsPrefix)
		if isHostLog {
			if _, exists := existingByFile[item.staged.FileName]; exists {
				continue
			}
		}
		stored, pErr := m.svc.blobStore.Promote(attCtx, job.ProjectID, job.ID, item.spec.RelativePath, item.staged.SHA256Digest)
		if pErr != nil {
			m.logger.Warn("crash_evidence_promote_skipped",
				slog.String("execution_id", job.ID),
				slog.String("rel_path", item.spec.RelativePath),
				slog.String("error", pErr.Error()),
			)
			continue
		}
		if _, exists := existingByStorage[stored.StoragePath]; exists && !isHostLog {
			continue
		}
		if _, iErr := m.svc.evidenceRepo.InsertTx(attCtx, tx, evidence.InsertInput{
			ProjectID:         job.ProjectID,
			ExecutionResultID: resID,
			EvidenceType:      item.spec.EvidenceType,
			FileName:          item.staged.FileName,
			StoragePath:       stored.StoragePath,
			MimeType:          item.staged.MimeType,
			SizeBytes:         stored.SizeBytes,
			SHA256Digest:      stored.SHA256Digest,
		}); iErr != nil {
			return false, iErr
		}
		existingByFile[item.staged.FileName] = struct{}{}
		existingByStorage[stored.StoragePath] = struct{}{}
		inserted++
	}

	if createdResult || inserted > 0 {
		if err := m.svc.recordAuditTx(attCtx, tx, AuditEventSpec{
			EventType:  "execution.crash_evidence_recovered",
			EntityType: "execution_jobs",
			EntityID:   job.ID,
			ProjectID:  job.ProjectID,
			Metadata: map[string]any{
				"result_id":                 resID,
				"recovery_source":           recoverySource,
				"failure_classification":    summary.FailureClassification,
				"exit_code":                 waitRes.ExitCode,
				"oom_killed":                waitRes.OOMKilled,
				"timed_out":                 summary.TimedOut,
				"log_truncated":             summary.LogTruncated,
				"redaction_failed":          summary.RedactionFailed,
				"partial_artifacts_saved":   summary.PartialArtifactsSaved,
				"partial_artifacts_skipped": summary.PartialArtifactsSkipped,
				"partial_recovery_aborted":  summary.PartialRecoveryAborted,
				"new_evidence_count":        inserted,
			},
		}); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit crash evidence tx: %w", err)
	}
	return inserted > 0 || createdResult, nil
}

func classifyEvidenceStageFailure(err error) (string, string) {
	switch {
	case errors.Is(err, evidence.ErrExecutionQuotaExceeded):
		return FailureWorkerCrash, "execution aggregate evidence quota exceeded"
	case errors.Is(err, evidence.ErrScrubFailed):
		return FailureWorkerCrash, "evidence artifact failed security sanitization or validation"
	case errors.Is(err, evidence.ErrFileTooLarge):
		return FailureWorkerCrash, "worker evidence artifact exceeds size limit"
	case errors.Is(err, evidence.ErrUnsafePath):
		return FailureScopeViolation, "unsafe path or symlink rejected in worker evidence artifact"
	case errors.Is(err, evidence.ErrValidation), errors.Is(err, evidence.ErrUnsupportedMediaType):
		return FailureWorkerCrash, "worker evidence artifact failed structural validation"
	default:
		return FailureWorkerCrash, "failed to stage worker evidence artifact"
	}
}

func trimContainerLogForQuota(logs []byte, maxFileBytes, remainingExecutionBytes int64) []byte {
	if len(logs) == 0 {
		return nil
	}
	capBytes := int64(len(logs))
	if maxFileBytes > 0 && maxFileBytes < capBytes {
		capBytes = maxFileBytes
	}
	if remainingExecutionBytes >= 0 && remainingExecutionBytes < capBytes {
		capBytes = remainingExecutionBytes
	}
	if capBytes <= 0 {
		return nil
	}
	if int64(len(logs)) <= capBytes {
		return logs
	}
	cut := logs[:capBytes]
	for len(cut) > 0 && !utf8.Valid(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func (m *Manager) pollHeartbeatLoop(ctx context.Context, execID, workerID, outDir string) {
	ticker := time.NewTicker(m.cfg.HeartbeatPollInterval)
	defer ticker.Stop()

	var lastRecorded time.Time
	var lastPhase string
	var lastMsg string
	for {
		select {
		case <-ctx.Done():
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _, _ = m.pollHeartbeatOnce(flushCtx, execID, workerID, outDir, lastRecorded, lastPhase, lastMsg)
			flushCancel()
			return
		case <-ticker.C:
			lastRecorded, lastPhase, lastMsg = m.pollHeartbeatOnce(ctx, execID, workerID, outDir, lastRecorded, lastPhase, lastMsg)
		}
	}
}

func (m *Manager) pollHeartbeatOnce(
	ctx context.Context,
	execID, workerID, outDir string,
	lastRecorded time.Time,
	lastPhase, lastMsg string,
) (time.Time, string, string) {
	hb, hbAt, ok, err := ReadWorkerHeartbeat(outDir)
	if err != nil || !ok {
		return lastRecorded, lastPhase, lastMsg
	}
	cleanPhase := SanitizeHeartbeatPhase(hb.Phase)
	cleanMsg := RedactExecutionText(hb.Message, MaxHeartbeatMessageBytes)

	if hbAt.After(lastRecorded) {
		hbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, rErr := m.svc.RecordHeartbeatWithTelemetry(hbCtx, execID, workerID, hbAt, HeartbeatTelemetry{
			Phase:   cleanPhase,
			Message: cleanMsg,
		})
		cancel()
		if rErr == nil {
			return hbAt, cleanPhase, cleanMsg
		}
		return lastRecorded, lastPhase, lastMsg
	}

	if cleanPhase != lastPhase || cleanMsg != lastMsg {
		if broker := m.svc.EventBroker(); broker != nil {
			broker.PublishHeartbeat(execID, StatusRunning, cleanPhase, cleanMsg, m.svc.Now())
		}
		return lastRecorded, cleanPhase, cleanMsg
	}
	return lastRecorded, lastPhase, lastMsg
}

type liveIPCState struct {
	lastFrameSHA    string
	lastFrameEmitAt time.Time
	lastStepSeq     uint64
	securityAborted bool
}

func (m *Manager) pollLiveIPCLoop(
	ctx context.Context,
	execID, workerID string,
	attemptNumber int,
	isBrowserWorker bool,
	allowStepTelemetry bool,
	outDir string,
	allowedTCIDs map[string]struct{},
) {
	ticker := time.NewTicker(m.cfg.LivePollInterval)
	defer ticker.Stop()

	state := liveIPCState{}
	for {
		select {
		case <-ctx.Done():
			if !state.securityAborted {
				flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = m.pollLiveIPCOnce(flushCtx, execID, workerID, attemptNumber, isBrowserWorker, allowStepTelemetry, outDir, allowedTCIDs, state)
				flushCancel()
			}
			return
		case <-ticker.C:
			state = m.pollLiveIPCOnce(ctx, execID, workerID, attemptNumber, isBrowserWorker, allowStepTelemetry, outDir, allowedTCIDs, state)
			if state.securityAborted {
				return
			}
		}
	}
}

func (m *Manager) pollLiveIPCOnce(
	ctx context.Context,
	execID, workerID string,
	attemptNumber int,
	isBrowserWorker bool,
	allowStepTelemetry bool,
	outDir string,
	allowedTCIDs map[string]struct{},
	state liveIPCState,
) liveIPCState {
	broker := m.svc.EventBroker()
	if broker == nil {
		return state
	}

	if isBrowserWorker {
		snap, foundFrame, fErr := ReadLiveJPEGFrame(outDir)
		if fErr != nil {
			if errors.Is(fErr, ErrWorkspaceSecurity) {
				m.logger.Warn("live_frame_ipc_security_violation",
					slog.String("execution_id", execID),
					slog.String("error", fErr.Error()),
				)
				state.securityAborted = true
				return state
			}
		} else if foundFrame && snap.SHA256 != state.lastFrameSHA {
			now := m.svc.Now()
			if state.lastFrameEmitAt.IsZero() || now.Sub(state.lastFrameEmitAt) >= MinLiveFrameInterval {
				if _, emitted := broker.PublishLiveFrame(execID, snap.Data, snap.ModTime); emitted {
					state.lastFrameSHA = snap.SHA256
					state.lastFrameEmitAt = now
					recCtx, recCancel := context.WithTimeout(ctx, 2*time.Second)
					_, _ = m.svc.RecordBrowserFrameEmitted(recCtx, execID, snap.ModTime)
					recCancel()
				}
			}
		}
	}

	if allowStepTelemetry {
		step, seq, foundStep, sErr := ReadLiveStepTelemetry(outDir, execID, workerID, attemptNumber, allowedTCIDs)
		if sErr != nil {
			if errors.Is(sErr, ErrWorkspaceSecurity) {
				m.logger.Warn("live_step_ipc_security_violation",
					slog.String("execution_id", execID),
					slog.String("error", sErr.Error()),
				)
				state.securityAborted = true
				return state
			}
		} else if foundStep && seq > state.lastStepSeq {
			state.lastStepSeq = seq
			broker.PublishLiveStep(step)
		}
	}

	return state
}

func extractAllowedTestCaseIDs(raw json.RawMessage) map[string]struct{} {
	cases, err := ValidateFrozenTestCases(raw)
	if err != nil || len(cases) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(cases))
	for _, tc := range cases {
		if norm, ok := project.NormalizeUUID(tc.ID); ok {
			out[norm] = struct{}{}
		}
	}
	return out
}

func (m *Manager) failPreDispatch(jobID, msg string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fc := FailureInfraStartup
	_, _ = m.svc.Transition(ctx, jobID, StatusFailed, TransitionOptions{
		FailureClassification: &fc,
		ErrorMessage:          &msg,
		Reason:                "pre_dispatch_workspace_failed",
	})
}

func (m *Manager) finalizeTerminalTransition(jobID, status, failClass, msg, reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cur, err := m.svc.GetByID(ctx, jobID)
	if err != nil || IsTerminal(cur.Status) {
		return
	}
	fc := failClass
	_, _ = m.svc.Transition(ctx, jobID, status, TransitionOptions{
		FailureClassification: &fc,
		ErrorMessage:          &msg,
		Reason:                reason,
	})
	if cur.Module == ModuleAutomation {
		MarkAutoRegPendingBlocked(ctx, m.svc.db, m.svc.audit, cur.ProjectID, cur.ID, msg)
	}
}

func (m *Manager) isContainerOwnedByManager(c runtime.ManagedContainerInfo) bool {
	if m.cfg.DBScope == "" {
		return true
	}
	if c.DBScope != m.cfg.DBScope {
		return false
	}
	return runtime.ValidateOwnedLabelsForScope(c.Labels, m.cfg.DBScope) == nil
}

func (m *Manager) harvestAndRemoveContainer(ctx context.Context, c runtime.ManagedContainerInfo, recoverySource string) {
	// Defense-in-depth: verify ownership scope before any inspect, stop, log stream, or removal.
	if !m.isContainerOwnedByManager(c) {
		m.logger.Warn("refusing_to_reap_foreign_container",
			slog.String("execution_id", c.ExecutionID),
			slog.String("container_id", c.ID),
			slog.String("component", c.Component),
			slog.String("source", recoverySource),
		)
		return
	}
	// Re-check in-memory ownership immediately before destructive actions during orphan reaping.
	if recoverySource == "orphan_container_recovery" && m.isActiveInMemory(c.ExecutionID) {
		return
	}
	if c.Component != "egress-proxy" && c.ExecutionID != "" && m.svc != nil {
		if job, gErr := m.svc.GetByID(ctx, c.ExecutionID); gErr == nil && job.Status != StatusCompleted {
			var waitRes runtime.WaitResult
			if info, iErr := m.rt.InspectContainer(ctx, c.ID); iErr == nil {
				waitRes.ContainerID = c.ID
				waitRes.ExitCode = info.ExitCode
				waitRes.OOMKilled = info.OOMKilled
			}
			// If container is still running, stop it gracefully first so final stdio reaches log buffer.
			if c.Running {
				stopCtx, stopCancel := context.WithTimeout(ctx, m.cfg.StopTimeout+5*time.Second)
				_, _ = m.rt.StopContainer(stopCtx, c.ID, m.cfg.StopTimeout)
				stopCancel()
				if info, iErr := m.rt.InspectContainer(ctx, c.ID); iErr == nil {
					waitRes.ExitCode = info.ExitCode
					waitRes.OOMKilled = info.OOMKilled
				}
			}

			logBuf := newContainerLogBuffer(m.cfg.LogRedactor)
			if logStreamer, ok := m.rt.(runtime.ContainerLogStreamer); ok {
				logCtx, logCancel := context.WithTimeout(ctx, defaultOrphanLogTimeout)
				_ = logStreamer.StreamContainerLogs(logCtx, c.ID, runtime.LogStreamOptions{
					Follow:       false,
					Tail:         "all",
					MaxLineBytes: MaxLogMessageBytes,
				}, func(line runtime.ContainerLogLine) {
					logBuf.Append(line.Stream, line.Line, line.Timestamp)
				})
				logCancel()
			}
			logSnap := logBuf.Snapshot()

			outDir := ""
			candidateOut := filepath.Join(m.cfg.WorkDir, fmt.Sprintf("%s-a%d", job.ID, job.AttemptNumber), "out")
			if st, stErr := os.Lstat(candidateOut); stErr == nil && st.IsDir() {
				outDir = candidateOut
			}
			fc := FailureWorkerCrash
			if job.FailureClassification != nil && *job.FailureClassification != "" {
				fc = *job.FailureClassification
			}
			reason := "orphan worker container recovered after control plane interruption"
			if waitRes.OOMKilled {
				reason = fmt.Sprintf("orphan worker container was terminated by OOM killer (exit code %d)", waitRes.ExitCode)
			} else if job.ErrorMessage != nil && *job.ErrorMessage != "" {
				reason = *job.ErrorMessage
			}
			if _, attErr := m.attachHostCrashEvidence(ctx, job, waitRes, logSnap, outDir, fc, reason, recoverySource); attErr != nil {
				m.logger.Warn("orphan_crash_evidence_recovery_failed",
					slog.String("execution_id", job.ID),
					slog.String("container_id", c.ID),
					slog.String("error", attErr.Error()),
				)
			}
		}
	}

	if remErr := m.rt.RemoveContainer(ctx, c.ID, runtime.RemoveOptions{
		ForceAfterStopTimeout: true,
		GracefulTimeout:       m.cfg.StopTimeout,
	}); remErr == nil || errors.Is(remErr, runtime.ErrContainerNotFound) {
		m.logger.Info("reaped_orphan_managed_container",
			slog.String("execution_id", c.ExecutionID),
			slog.String("container_id", c.ID),
			slog.String("component", c.Component),
		)
	} else if errors.Is(remErr, runtime.ErrContainerNotOwned) {
		m.logger.Warn("refusing_to_reap_foreign_container",
			slog.String("execution_id", c.ExecutionID),
			slog.String("container_id", c.ID),
			slog.String("component", c.Component),
			slog.String("source", recoverySource),
		)
	} else if errors.Is(remErr, runtime.ErrContainerRemoveInProgress) {
		m.logger.Info("orphan_container_removal_in_progress",
			slog.String("execution_id", c.ExecutionID),
			slog.String("container_id", c.ID),
			slog.String("component", c.Component),
		)
	} else {
		m.logger.Warn("orphan_container_remove_failed",
			slog.String("execution_id", c.ExecutionID),
			slog.String("container_id", c.ID),
			slog.String("component", c.Component),
			slog.String("error", remErr.Error()),
		)
	}
}

func (m *Manager) reapOrphansSafe(ctx context.Context) {
	m.reapMu.Lock()
	defer m.reapMu.Unlock()

	reapCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	containers, err := m.rt.ListManagedContainers(reapCtx)
	if err == nil {
		for _, c := range containers {
			if !m.isContainerOwnedByManager(c) {
				m.logger.Warn("skipping_foreign_managed_container",
					slog.String("execution_id", c.ExecutionID),
					slog.String("container_id", c.ID),
				)
				continue
			}
			if m.isActiveInMemory(c.ExecutionID) {
				continue
			}
			active, dbErr := m.repo.IsJobActive(reapCtx, c.ExecutionID)
			if dbErr != nil || active {
				continue
			}
			// Double-check in-memory and DB state immediately before reaping to close create/reap races.
			if m.isActiveInMemory(c.ExecutionID) {
				continue
			}
			active2, dbErr2 := m.repo.IsJobActive(reapCtx, c.ExecutionID)
			if dbErr2 != nil || active2 {
				continue
			}
			m.harvestAndRemoveContainer(reapCtx, c, "orphan_container_recovery")
		}
	}

	nets, netErr := m.rt.ListExecNetworks(reapCtx)
	if netErr == nil {
		for _, n := range nets {
			execID := parseExecIDFromNetworkName(n)
			if execID != "" && m.isActiveInMemory(execID) {
				continue
			}
			if execID != "" {
				active, dbErr := m.repo.IsJobActive(reapCtx, execID)
				if dbErr != nil || active {
					continue
				}
				if m.isActiveInMemory(execID) {
					continue
				}
			}
			if remErr := m.rt.RemoveIsolatedExecNetwork(reapCtx, n); remErr == nil {
				m.logger.Info("reaped_orphan_exec_network", slog.String("network", n))
			}
		}
	}

	// Reap stale host work directories whose execution_id is confirmed inactive,
	// recovering valid partial artifacts first for non-Completed executions.
	entries, readErr := os.ReadDir(m.cfg.WorkDir)
	if readErr == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			execID := parseExecIDFromWorkDirName(entry.Name())
			if execID == "" || m.isActiveInMemory(execID) {
				continue
			}
			active, dbErr := m.repo.IsJobActive(reapCtx, execID)
			if dbErr == nil && !active {
				workDir := filepath.Join(m.cfg.WorkDir, entry.Name())
				outDir := filepath.Join(workDir, "out")
				if m.svc != nil {
					if job, gErr := m.svc.GetByID(reapCtx, execID); gErr == nil && job.Status != StatusCompleted {
						fc := FailureWorkerCrash
						if job.FailureClassification != nil && *job.FailureClassification != "" {
							fc = *job.FailureClassification
						}
						reason := "orphan execution workspace recovered after control plane interruption"
						if job.ErrorMessage != nil && *job.ErrorMessage != "" {
							reason = *job.ErrorMessage
						}
						if _, attErr := m.attachHostCrashEvidence(reapCtx, job, runtime.WaitResult{}, containerLogSnapshot{}, outDir, fc, reason, "orphan_workdir_recovery"); attErr != nil {
							m.logger.Warn("orphan_workdir_recovery_failed",
								slog.String("execution_id", job.ID),
								slog.String("error", attErr.Error()),
							)
						}
					}
				}
				_ = removeExecutionWorkDir(workDir)
			}
		}
	}

	if m.inventoryIngestor != nil {
		if expiredCount, _, rErr := m.inventoryIngestor.ReapExpiredBlobReservations(reapCtx, 10*time.Minute); rErr != nil {
			m.logger.Warn("reap_expired_blob_reservations_failed", slog.String("error", rErr.Error()))
		} else if expiredCount > 0 {
			m.logger.Info("reaped_expired_blob_reservations", slog.Int("expired_count", expiredCount))
		}
	}
}

func (m *Manager) isActiveInMemory(execID string) bool {
	norm, ok := project.NormalizeUUID(execID)
	if !ok {
		return false
	}
	m.activeMu.Lock()
	defer m.activeMu.Unlock()
	_, exists := m.active[norm]
	return exists
}

func (h *activeExecHandle) cleanupRuntime(ctx context.Context, rt runtime.ExecIsolationRuntime, stopTimeout time.Duration, logger *slog.Logger) {
	if h == nil {
		return
	}
	h.cleanupOnce.Do(func() {
		h.mu.Lock()
		workerCID := h.workerCID
		proxyCID := h.proxyCID
		execNet := h.execNetName
		adminCli := h.adminClient
		contactSrv := h.contactSrv
		secClean := h.secretClean
		workDir := h.workDir
		execID := h.execID
		h.mu.Unlock()

		if workerCID != "" && rt != nil {
			if err := rt.RemoveContainer(ctx, workerCID, runtime.RemoveOptions{
				ForceAfterStopTimeout: true,
				GracefulTimeout:       stopTimeout,
			}); err != nil && !errors.Is(err, runtime.ErrContainerNotFound) && logger != nil {
				logger.Warn("worker_container_cleanup_failed", slog.String("execution_id", execID), slog.String("error", err.Error()))
			}
		}
		if adminCli != nil {
			_ = adminCli.RevokeLease(ctx, execID)
		}
		if proxyCID != "" && rt != nil {
			if err := rt.RemoveContainer(ctx, proxyCID, runtime.RemoveOptions{
				ForceAfterStopTimeout: true,
				GracefulTimeout:       3 * time.Second,
			}); err != nil && !errors.Is(err, runtime.ErrContainerNotFound) && logger != nil {
				logger.Warn("proxy_container_cleanup_failed", slog.String("execution_id", execID), slog.String("error", err.Error()))
			}
		}
		if contactSrv != nil {
			_ = contactSrv.Close()
		}
		if execNet != "" && rt != nil {
			_ = rt.RemoveIsolatedExecNetwork(ctx, execNet)
		}
		if secClean != nil {
			_ = secClean()
		}
		if workDir != "" {
			_ = removeExecutionWorkDir(workDir)
		}
	})
}

func removeExecutionWorkDir(workDir string) error {
	// Unseal read-only 0555 control directory and read-only source_audit repo directory before host cleanup.
	ctrlPath := filepath.Join(workDir, ipcControlSubdir)
	if _, err := os.Lstat(ctrlPath); err == nil {
		_ = os.Chmod(ctrlPath, 0o755) // #nosec G302 -- transient host cleanup permission immediately followed by os.RemoveAll
	}
	repoPath := filepath.Join(workDir, "repo")
	if _, err := os.Lstat(repoPath); err == nil {
		_ = unsealDirForRemoval(repoPath)
	}
	return os.RemoveAll(workDir)
}

func (m *Manager) extractHostGitHubToken(mat *MaterializedSecrets) string {
	if mat == nil || mat.Mount.HostDir == "" || mat.AuthSecretFile == nil {
		return ""
	}
	authPath := filepath.Join(mat.Mount.HostDir, DefaultAuthSecretFileName)
	raw, err := os.ReadFile(authPath) // #nosec G304 -- path derived strictly from server-owned MaterializedSecrets.Mount.HostDir + constant DefaultAuthSecretFileName
	if err != nil || len(raw) == 0 {
		return ""
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	var bundle struct {
		TargetAuth map[string]any `json:"target_auth"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil || bundle.TargetAuth == nil {
		return ""
	}
	for _, key := range []string{"token", "github_token", "access_token", "pat", "bearer_token"} {
		if v, ok := bundle.TargetAuth[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func zeroTokenBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (m *Manager) lookupTargetGitHubConnection(ctx context.Context, execID, projectID string) (ownerUserID, connID, status string, err error) {
	if m.cfg.GitHubTargetConnectionLookup != nil {
		return m.cfg.GitHubTargetConnectionLookup(ctx, execID, projectID)
	}
	if m.svc == nil || m.svc.db == nil {
		return "", "", "", nil
	}
	var rawConn sql.NullString
	var rawStatus sql.NullString
	qErr := m.svc.db.QueryRowContext(ctx, `
		SELECT p.created_by::text,
		       pt.github_connection_id::text,
		       CASE
		           WHEN pt.github_connection_id IS NULL THEN NULL
		           WHEN gc.id IS NULL THEN 'missing'
		           WHEN gc.user_id <> p.created_by THEN 'cross_owner'
		           ELSE gc.status
		       END
		  FROM execution_jobs ej
		  JOIN test_plans tp ON tp.id = ej.test_plan_id AND tp.project_id = ej.project_id
		  JOIN project_targets pt ON pt.id = tp.target_id AND pt.project_id = ej.project_id
		  JOIN projects p ON p.id = ej.project_id
		  LEFT JOIN github_connections gc ON gc.id = pt.github_connection_id
		 WHERE ej.id = $1::uuid AND ej.project_id = $2::uuid`, execID, projectID).
		Scan(&ownerUserID, &rawConn, &rawStatus)
	if errors.Is(qErr, sql.ErrNoRows) {
		return "", "", "", nil
	}
	if qErr != nil {
		return "", "", "", qErr
	}
	if rawConn.Valid {
		connID = strings.TrimSpace(rawConn.String)
	}
	if rawStatus.Valid {
		status = strings.TrimSpace(rawStatus.String)
	}
	return ownerUserID, connID, status, nil
}

// resolveHostGitHubAuth resolves the host-side read-only token strictly for acquisition.
// If the target is linked to a github_connection_id, resolution MUST succeed via
// GitHubConnectionTokenResolver and NEVER falls back to legacy auth.json or unauthenticated fetch.
func (m *Manager) resolveHostGitHubAuth(ctx context.Context, in DispatchInput) (tokBuf []byte, connID string, authSource string, err error) {
	if err := ctx.Err(); err != nil {
		return nil, "", "", err
	}
	ownerID, linkedConnID, connStatus, lookupErr := m.lookupTargetGitHubConnection(ctx, in.Job.ID, in.Job.ProjectID)
	if lookupErr != nil {
		return nil, "", "", fmt.Errorf("%w: lookup github connection binding: %v", ErrGitHubAcquisitionDenied, lookupErr)
	}
	if linkedConnID != "" {
		if connStatus != "active" {
			return nil, linkedConnID, "github_connection", fmt.Errorf("%w: linked github connection is %s", ErrGitHubAcquisitionDenied, connStatus)
		}
		if m.cfg.GitHubConnectionTokenResolver == nil {
			return nil, linkedConnID, "github_connection", fmt.Errorf("%w: github connection token resolver not configured", ErrGitHubAcquisitionDenied)
		}
		resolveCtx := ctx
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			resolveCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
		}
		resolved, rErr := m.cfg.GitHubConnectionTokenResolver(resolveCtx, ownerID, linkedConnID)
		if rErr != nil {
			return nil, linkedConnID, "github_connection", fmt.Errorf("%w: resolve github connection token: %v", ErrGitHubAcquisitionDenied, RedactExecutionError(rErr))
		}
		if strings.TrimSpace(resolved) == "" {
			return nil, linkedConnID, "github_connection", fmt.Errorf("%w: resolved github connection token is empty", ErrGitHubAcquisitionDenied)
		}
		return []byte(strings.TrimSpace(resolved)), linkedConnID, "github_connection", nil
	}

	legacy := m.extractHostGitHubToken(in.MaterializedSecrets)
	if legacy != "" {
		return []byte(legacy), "", "legacy_target_auth", nil
	}
	return nil, "", "unauthenticated", nil
}

// RedactExecutionError sanitizes error text before surfacing or logging (never exposes tokens).
func RedactExecutionError(err error) string {
	if err == nil {
		return ""
	}
	return evidence.RedactText(err.Error())
}

func (m *Manager) acquireSourceAuditRepo(ctx context.Context, in DispatchInput, repoDir string) (GitHubAcquireResult, string, string, error) {
	tokBuf, connID, authSource, authErr := m.resolveHostGitHubAuth(ctx, in)
	if authErr != nil {
		return GitHubAcquireResult{}, connID, authSource, authErr
	}
	defer zeroTokenBytes(tokBuf)

	if err := ctx.Err(); err != nil {
		return GitHubAcquireResult{}, connID, authSource, err
	}

	req := GitHubAcquireRequest{
		RepoURL:   in.Spec.Target.URL,
		CommitSHA: in.Spec.Target.CommitSHA,
		AuthToken: string(tokBuf),
		DestDir:   repoDir,
	}
	defer func() {
		req.AuthToken = ""
	}()

	if m.cfg.RepoAcquirer != nil {
		res, err := m.cfg.RepoAcquirer(ctx, req, in.Spec.Scope.RepoLimits)
		if err != nil {
			return GitHubAcquireResult{}, connID, authSource, err
		}
		if err := lockDirReadOnly(repoDir, m.cfg.GitHubAcquireConfig.chmodFn); err != nil {
			return GitHubAcquireResult{}, connID, authSource, fmt.Errorf("%w: failed to lock acquired repository read-only: %v", ErrGitHubArchiveUnsafe, err)
		}
		return res, connID, authSource, nil
	}

	acqCfg := m.cfg.GitHubAcquireConfig
	if lim := in.Spec.Scope.RepoLimits; lim != nil {
		if lim.MaxArchiveMB > 0 {
			acqCfg.MaxArchiveBytes = int64(lim.MaxArchiveMB) * 1024 * 1024
		}
		if lim.MaxExtractedMB > 0 {
			acqCfg.MaxExtracted = int64(lim.MaxExtractedMB) * 1024 * 1024
		}
		if lim.MaxFileCount > 0 {
			acqCfg.MaxFiles = lim.MaxFileCount
		}
		if lim.MaxSingleFileKB > 0 {
			acqCfg.MaxSingleFile = int64(lim.MaxSingleFileKB) * 1024
		}
	}
	res, err := AcquireGitHubRepository(ctx, acqCfg, req)
	return res, connID, authSource, err
}

func (m *Manager) recordAuditBestEffort(ctx context.Context, projectID, eventType, entityID string, meta map[string]any) error {
	if m.svc == nil || m.svc.db == nil || m.svc.audit == nil {
		return nil
	}
	txCtx, cancel := context.WithTimeout(ctx, DefaultTxTimeout)
	defer cancel()
	tx, err := m.svc.db.BeginTx(txCtx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var projPtr *string
	if strings.TrimSpace(projectID) != "" {
		p := projectID
		projPtr = &p
	}
	if _, err := m.svc.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  eventType,
		EntityType: "execution_jobs",
		EntityID:   entityID,
		ProjectID:  projPtr,
		Metadata:   meta,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

type dockerRuntimeDispatcher struct {
	mgr      *Manager
	handle   *activeExecHandle
	workDir  string
	outDir   string
	sockDir  string
	specPath string
}

func (d *dockerRuntimeDispatcher) Dispatch(ctx context.Context, in DispatchInput) (DispatchResult, error) {
	cfg := d.mgr.cfg
	imageKey := ResolveWorkerImageKey(in.Spec)
	imageRef := strings.TrimSpace(cfg.WorkerImages[imageKey])
	if imageRef == "" {
		return DispatchResult{}, fmt.Errorf("%w: no pinned worker image configured for worker image key %q (worker_type=%q)", ErrDispatchBeforeLaunch, imageKey, in.Job.WorkerType)
	}
	if len(d.mgr.lockedDigests) > 0 {
		if err := VerifyImageMatchesLock(imageKey, imageRef, d.mgr.lockedDigests); err != nil {
			return DispatchResult{}, fmt.Errorf("%w: %w", ErrDispatchBeforeLaunch, err)
		}
	}

	if err := WriteSpecFileReadOnly(d.specPath, in.Spec); err != nil {
		return DispatchResult{}, fmt.Errorf("%w: stage spec.json: %v", ErrDispatchBeforeLaunch, err)
	}

	var (
		netName         = runtime.NetworkNone
		proxyURL        string
		proxyIP         string
		repoDirHostPath string
	)
	if !isOfflineWorkerType(in.Job.WorkerType) {
		if in.MaterializedSecrets == nil || strings.TrimSpace(in.MaterializedSecrets.ProxyTokenValue) == "" {
			return DispatchResult{}, fmt.Errorf("%w: missing materialized proxy.token for networked worker", ErrDispatchBeforeLaunch)
		}
		adminToken, err := generateRandomHexToken(32)
		if err != nil {
			return DispatchResult{}, fmt.Errorf("%w: generate proxy admin token: %v", ErrDispatchBeforeLaunch, err)
		}
		hmacSecret, err := generateRandomHexToken(32)
		if err != nil {
			return DispatchResult{}, fmt.Errorf("%w: generate proxy hmac secret: %v", ErrDispatchBeforeLaunch, err)
		}

		execNet, err := d.mgr.rt.CreateIsolatedExecNetwork(ctx, in.Job.ID, in.Job.AttemptNumber)
		if err != nil {
			return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
		}
		d.handle.mu.Lock()
		d.handle.execNetName = execNet.Name
		d.handle.mu.Unlock()

		contactSock := filepath.Join(d.sockDir, "contact.sock")
		contactSrv, err := StartTargetContactServer(contactSock, in.Job.ID, hmacSecret, d.mgr.svc, d.mgr.logger)
		if err != nil {
			return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
		}
		d.handle.mu.Lock()
		d.handle.contactSrv = contactSrv
		d.handle.mu.Unlock()

		proxyHandle, err := d.mgr.rt.LaunchExecProxyContainer(ctx, runtime.ProxyContainerSpec{
			ExecutionID:        in.Job.ID,
			AttemptNumber:      in.Job.AttemptNumber,
			DBScope:            d.mgr.cfg.DBScope,
			InstanceID:         d.mgr.cfg.ManagerID,
			Image:              cfg.EgressProxyImage,
			User:               cfg.WorkerUser,
			ExecNetwork:        execNet,
			LabNetwork:         cfg.LabNetwork,
			ExternalNetwork:    cfg.ExternalNetwork,
			SocketHostDir:      d.sockDir,
			AdminToken:         adminToken,
			HMACSecret:         hmacSecret,
			LabSubnetCIDR:      cfg.LabSubnetCIDR,
			ExternalSubnetCIDR: cfg.ExternalSubnetCIDR,
			EgressProxyPort:    runtime.DefaultEgressProxyPort,
		})
		if err != nil {
			return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
		}
		d.handle.mu.Lock()
		d.handle.proxyCID = proxyHandle.ID
		d.handle.mu.Unlock()

		adminSock := filepath.Join(d.sockDir, "admin.sock")
		adminClient, err := NewProxyAdminClient(adminSock, adminToken, 3*time.Second)
		if err != nil {
			return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
		}
		d.handle.mu.Lock()
		d.handle.adminClient = adminClient
		d.handle.mu.Unlock()

		readyCtx, cancelReady := context.WithTimeout(ctx, 10*time.Second)
		readyErr := adminClient.WaitReady(readyCtx)
		cancelReady()
		if readyErr != nil {
			return DispatchResult{}, fmt.Errorf("%w: proxy admin socket did not become ready: %v", ErrDispatchBeforeLaunch, readyErr)
		}

		leaseReq := buildProxyLeaseFromSpec(in.Job, in.Spec, in.MaterializedSecrets.ProxyTokenValue)
		if regErr := adminClient.RegisterLease(ctx, leaseReq); regErr != nil {
			return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, regErr)
		}

		netName = execNet.Name
		proxyIP = execNet.ProxyIP
		proxyURL = fmt.Sprintf("http://sentriq-egress-proxy:%d", runtime.DefaultEgressProxyPort)
	}

	cmdBuilder := cfg.CommandBuilder
	if cmdBuilder == nil {
		cmdBuilder = DefaultCommandBuilder
	}
	cmd := cmdBuilder(in.Spec)
	if len(cmd) == 0 {
		return DispatchResult{}, fmt.Errorf("%w: fail-closed command builder rejected worker_type=%q module=%q", ErrDispatchBeforeLaunch, in.Job.WorkerType, in.Job.Module)
	}
	if err := VerifyCommandImageCompatibility(imageKey, cmd); err != nil {
		return DispatchResult{}, fmt.Errorf("%w: %w", ErrDispatchBeforeLaunch, err)
	}
	controlDirHostPath := ""
	if in.Spec.SchemaVersion == JobSpecSchemaVersionV1_1 && in.Spec.Runtime != nil && in.Spec.Runtime.ControlDir == WorkerControlDir {
		workDir := filepath.Dir(d.outDir)
		if err := ensureHardenedIPCDir(workDir, ipcControlSubdir, IPCControlDirMode); err != nil {
			return DispatchResult{}, fmt.Errorf("%w: prepare control dir: %v", ErrDispatchBeforeLaunch, err)
		}
		if err := ensureHardenedIPCDir(workDir, ipcOutSubdir, IPCOutputDirMode); err != nil {
			return DispatchResult{}, fmt.Errorf("%w: prepare ipc dir: %v", ErrDispatchBeforeLaunch, err)
		}
		controlDirHostPath = filepath.Join(workDir, ipcControlSubdir)
		_ = os.Chmod(controlDirHostPath, IPCControlDirMode)
	}

	if in.Job.WorkerType == WorkerSourceAudit {
		repoDirHostPath = filepath.Join(d.workDir, "repo")
		acqRes, connID, authSource, acqErr := d.mgr.acquireSourceAuditRepo(ctx, in, repoDirHostPath)
		if acqErr != nil {
			_ = unsealDirForRemoval(repoDirHostPath)
			_ = os.RemoveAll(repoDirHostPath)
			return DispatchResult{}, fmt.Errorf("%w: source_audit repo acquisition failed: %v", ErrDispatchBeforeLaunch, acqErr)
		}
		if d.mgr.svc != nil && d.mgr.svc.audit != nil && d.mgr.svc.db != nil {
			projID := in.Job.ProjectID
			auditMeta := map[string]any{
				"owner":           acqRes.Owner,
				"repo":            acqRes.Repo,
				"commit_or_ref":   acqRes.CommitOrRef,
				"archive_sha256":  acqRes.ArchiveSHA256,
				"archive_bytes":   acqRes.ArchiveBytes,
				"extracted_files": acqRes.ExtractedFiles,
				"extracted_bytes": acqRes.ExtractedBytes,
				"auth_source":     authSource,
			}
			if connID != "" {
				auditMeta["github_connection_id"] = connID
			}
			_ = d.mgr.recordAuditBestEffort(ctx, projID, "source_audit.repo_acquired", in.Job.ID, auditMeta)
		}
		if scaRes, _, scaErr := runHostSideSCAScan(d.workDir, repoDirHostPath, d.mgr.cfg.SCAVulnDBPath, d.mgr.cfg.SCAVulnDBSHA256); scaErr != nil {
			d.mgr.logger.Warn("source_audit_host_sca_failed",
				slog.String("execution_id", in.Job.ID),
				slog.String("error", scaErr.Error()),
			)
		} else if d.mgr.svc != nil && d.mgr.svc.audit != nil && d.mgr.svc.db != nil {
			projID := in.Job.ProjectID
			_ = d.mgr.recordAuditBestEffort(ctx, projID, "source_audit.sca_scanned", in.Job.ID, map[string]any{
				"offline_only":   scaRes.OfflineOnly,
				"read_only":      scaRes.ReadOnly,
				"scan_status":    scaRes.Status,
				"db_status":      scaRes.DBMetadata.Status,
				"db_version":     scaRes.DBMetadata.DBVersion,
				"finding_count":  len(scaRes.Findings),
				"result_sha256":  scaRes.ResultSHA256,
				"limitations":    scaRes.Limitations,
			})
		}
	}

	cSpec, err := BuildRuntimeContainerSpec(in, RuntimeSpecOptions{
		ImageRef:               imageRef,
		AllowedInternalNetwork: netName,
		ProxyURL:               proxyURL,
		ProxyIP:                proxyIP,
		WorkerUser:             cfg.WorkerUser,
		DBScope:                d.mgr.cfg.DBScope,
		InstanceID:             d.mgr.cfg.ManagerID,
		SpecFilePath:           d.specPath,
		ControlDirHostPath:     controlDirHostPath,
		RepoDirHostPath:        repoDirHostPath,
		OutputDirHostPath:      d.outDir,
		Command:                cmd,
	})
	if err != nil {
		return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
	}

	workerHandle, err := d.mgr.rt.CreateContainer(ctx, cSpec)
	if err != nil {
		return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
	}
	d.handle.mu.Lock()
	specCopy := in.Spec
	d.handle.spec = &specCopy
	d.handle.workerCID = workerHandle.ID
	d.handle.mu.Unlock()

	if err := d.mgr.rt.StartContainer(ctx, workerHandle.ID); err != nil {
		return DispatchResult{}, fmt.Errorf("%w: %v", ErrDispatchBeforeLaunch, err)
	}

	workerID := ""
	if in.Job.WorkerID != nil {
		workerID = *in.Job.WorkerID
	}
	return DispatchResult{
		WorkerID:        workerID,
		ContainerID:     workerHandle.ID,
		DispatchedAt:    d.mgr.svc.Now(),
		SecretOwnership: SecretOwnershipTransferred,
	}, nil
}

func buildProxyLeaseFromSpec(job Job, spec JobSpec, proxyToken string) ProxyLeaseRegisterRequest {
	endpoints := make([]ProxyLabEndpoint, 0, len(spec.Target.PrivateLabEndpoints))
	for _, ep := range spec.Target.PrivateLabEndpoints {
		endpoints = append(endpoints, ProxyLabEndpoint(ep))
	}
	ttl := job.TimeoutSeconds + 120
	if ttl < 60 {
		ttl = 60
	}
	return ProxyLeaseRegisterRequest{
		ExecutionID:          job.ID,
		Token:                proxyToken,
		IsPrivateLab:         spec.Target.IsPrivateLab,
		PrivateLabEndpoints:  endpoints,
		AllowedHosts:         append([]string(nil), spec.Scope.AllowedHosts...),
		IncludePaths:         append([]string(nil), spec.Scope.IncludePaths...),
		ExcludePaths:         append([]string(nil), spec.Scope.ExcludePaths...),
		AllowedMethods:       append([]string(nil), spec.Scope.AllowedMethods...),
		AllowedAuthPostPaths: deriveAllowedAuthPostPaths(spec.Parameters),
		AllowActiveScan:      spec.Scope.AllowActiveScan,
		MaxRequestsPerSec:    spec.Scope.MaxRequestsPerSec,
		TTLSeconds:           ttl,
	}
}

func generateRandomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func parseExecIDFromNetworkName(name string) string {
	// Expected format: sentriq-exec-<32hex>-a[12]
	trimmed := strings.TrimPrefix(strings.TrimSpace(name), runtime.ExecNetworkNamePrefix)
	if len(trimmed) < 35 || (!strings.HasSuffix(trimmed, "-a1") && !strings.HasSuffix(trimmed, "-a2")) {
		return ""
	}
	hexPart := trimmed[:len(trimmed)-3]
	if len(hexPart) != 32 {
		return ""
	}
	formatted := fmt.Sprintf("%s-%s-%s-%s-%s", hexPart[0:8], hexPart[8:12], hexPart[12:16], hexPart[16:20], hexPart[20:32])
	if norm, ok := project.NormalizeUUID(formatted); ok {
		return norm
	}
	return ""
}

func parseExecIDFromWorkDirName(name string) string {
	// Expected format: <uuid>-a1 or <uuid>-a2
	if len(name) != 39 || (!strings.HasSuffix(name, "-a1") && !strings.HasSuffix(name, "-a2")) {
		return ""
	}
	if norm, ok := project.NormalizeUUID(name[:36]); ok {
		return norm
	}
	return ""
}
