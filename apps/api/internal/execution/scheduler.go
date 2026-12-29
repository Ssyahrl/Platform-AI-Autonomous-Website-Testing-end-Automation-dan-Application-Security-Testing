package execution

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
)

// SchedulerConfig configures background lifecycle tasks wired to Control Plane server startup.
type SchedulerConfig struct {
	ApprovalSweepInterval  time.Duration
	StaleReapInterval      time.Duration
	OrphanReapInterval     time.Duration
	RetentionSweepInterval time.Duration
	EvidenceOrphanGrace    time.Duration
	ReapConfig             ReapConfig
}

// SchedulerStats captures atomic execution counts for observability and testing.
type SchedulerStats struct {
	ApprovalSweepRuns     int64
	ApprovalSweepErrors   int64
	StaleReapRuns         int64
	StaleReapErrors       int64
	OrphanReapRuns        int64
	OrphanReapErrors      int64
	RetentionSweepRuns    int64
	RetentionSweepErrors  int64
	RetentionDeletedFiles int64
}

// LifecycleScheduler owns background execution governance tasks:
//   - Approval TTL Sweeper (SweepExpiredApprovals)
//   - Stale Job Reaper (ReapStaleJobs)
//   - Orphaned Secret Directory Cleanup (ReapOrphanedSecretDirs)
//   - 30-day Evidence Retention Sweeper (SweepExpiredEvidence)
//
// Transient DB failures are logged and tolerated so all loops resume cleanly when DB connectivity
// returns. Start prevents double-scheduling and Wait guarantees zero leaked goroutines on shutdown.
type LifecycleScheduler struct {
	svc                 *Service
	repo                *Repository
	mat                 *FileSecretMaterializer
	blobStore           evidence.BlobStore
	evidenceRepo        *evidence.Repository
	retentionDB         *sql.DB
	retentionStorageDir string
	retentionDays       int
	cfg                 SchedulerConfig
	logger              *slog.Logger

	started atomic.Bool
	wg      sync.WaitGroup

	approvalRuns          atomic.Int64
	approvalErrors        atomic.Int64
	reapRuns              atomic.Int64
	reapErrors            atomic.Int64
	orphanRuns            atomic.Int64
	orphanErrors          atomic.Int64
	retentionRuns         atomic.Int64
	retentionErrors       atomic.Int64
	retentionDeletedFiles atomic.Int64
}

// SchedulerOption configures optional background maintenance hooks on LifecycleScheduler.
type SchedulerOption func(*LifecycleScheduler)

// WithEvidenceOrphanReaper enables periodic cleanup of unreferenced blobs and terminal staging directories.
func WithEvidenceOrphanReaper(store evidence.BlobStore, repo *evidence.Repository) SchedulerOption {
	return func(s *LifecycleScheduler) {
		s.blobStore = store
		s.evidenceRepo = repo
	}
}

// WithEvidenceRetentionSweeper enables periodic ADR-006 retention sweeps deleting expired evidence blobs safely.
func WithEvidenceRetentionSweeper(db *sql.DB, storageDir string, retentionDays int) SchedulerOption {
	return func(s *LifecycleScheduler) {
		s.retentionDB = db
		s.retentionStorageDir = storageDir
		if retentionDays <= 0 {
			retentionDays = evidence.DefaultRetentionDays
		}
		s.retentionDays = retentionDays
	}
}

// NewLifecycleScheduler constructs a validated single-owner background scheduler.
func NewLifecycleScheduler(
	svc *Service,
	repo *Repository,
	mat *FileSecretMaterializer,
	cfg SchedulerConfig,
	logger *slog.Logger,
	opts ...SchedulerOption,
) (*LifecycleScheduler, error) {
	if svc == nil {
		return nil, fmt.Errorf("%w: execution service must not be nil", ErrValidation)
	}
	if repo == nil {
		return nil, fmt.Errorf("%w: execution repository must not be nil", ErrValidation)
	}
	if _, err := NormalizePollInterval(cfg.ApprovalSweepInterval); err != nil {
		return nil, fmt.Errorf("invalid approval sweep interval: %w", err)
	}
	if _, err := NormalizePollInterval(cfg.StaleReapInterval); err != nil {
		return nil, fmt.Errorf("invalid stale reap interval: %w", err)
	}
	if _, err := NormalizePollInterval(cfg.OrphanReapInterval); err != nil {
		return nil, fmt.Errorf("invalid orphan reap interval: %w", err)
	}
	if cfg.RetentionSweepInterval != 0 {
		if _, err := NormalizePollInterval(cfg.RetentionSweepInterval); err != nil {
			return nil, fmt.Errorf("invalid retention sweep interval: %w", err)
		}
	}
	if logger == nil {
		logger = slog.Default()
	}

	s := &LifecycleScheduler{
		svc:    svc,
		repo:   repo,
		mat:    mat,
		cfg:    cfg,
		logger: logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// Start launches the background loops bound to ctx. Calling Start more than once returns ErrSchedulerAlreadyRunning.
func (s *LifecycleScheduler) Start(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return ErrSchedulerAlreadyRunning
	}

	s.launchLoop(ctx, "approval_ttl_sweeper", s.cfg.ApprovalSweepInterval, s.stepApprovalSweep)
	s.launchLoop(ctx, "stale_job_reaper", s.cfg.StaleReapInterval, s.stepStaleReap)
	if s.mat != nil || (s.blobStore != nil && s.evidenceRepo != nil) {
		s.launchLoop(ctx, "orphan_reaper", s.cfg.OrphanReapInterval, s.stepOrphanReap)
	}
	if s.retentionDB != nil && s.retentionStorageDir != "" {
		interval := s.cfg.RetentionSweepInterval
		if interval <= 0 {
			interval = 6 * time.Hour
		}
		s.launchLoop(ctx, "evidence_retention_sweeper", interval, s.stepRetentionSweep)
	}
	return nil
}

// Wait blocks until all background scheduler goroutines have exited after ctx cancellation.
func (s *LifecycleScheduler) Wait() {
	s.wg.Wait()
}

// Stats returns a point-in-time snapshot of run and transient-error counts.
func (s *LifecycleScheduler) Stats() SchedulerStats {
	return SchedulerStats{
		ApprovalSweepRuns:     s.approvalRuns.Load(),
		ApprovalSweepErrors:   s.approvalErrors.Load(),
		StaleReapRuns:         s.reapRuns.Load(),
		StaleReapErrors:       s.reapErrors.Load(),
		OrphanReapRuns:        s.orphanRuns.Load(),
		OrphanReapErrors:      s.orphanErrors.Load(),
		RetentionSweepRuns:    s.retentionRuns.Load(),
		RetentionSweepErrors:  s.retentionErrors.Load(),
		RetentionDeletedFiles: s.retentionDeletedFiles.Load(),
	}
}

func (s *LifecycleScheduler) launchLoop(ctx context.Context, name string, interval time.Duration, fn func(context.Context)) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.logger.Info("execution_scheduler_started",
			slog.String("task", name),
			slog.Duration("interval", interval),
		)
		if err := RunPeriodic(ctx, interval, func(tickCtx context.Context) error {
			if tickCtx.Err() != nil {
				return tickCtx.Err()
			}
			fn(tickCtx)
			// Return nil so transient DB errors never kill the periodic loop permanently.
			return nil
		}); err != nil {
			s.logger.Warn("execution_scheduler_loop_error",
				slog.String("task", name),
				slog.String("error", err.Error()),
			)
		}
		s.logger.Info("execution_scheduler_stopped", slog.String("task", name))
	}()
}

func (s *LifecycleScheduler) stepApprovalSweep(ctx context.Context) {
	s.approvalRuns.Add(1)
	expiredIDs, err := s.svc.SweepExpiredApprovals(ctx)
	if err != nil {
		s.approvalErrors.Add(1)
		s.logger.Warn("approval_ttl_sweep_transient_error", slog.String("error", err.Error()))
		return
	}
	if len(expiredIDs) > 0 {
		s.logger.Info("approval_ttl_sweep_completed", slog.Int("expired_count", len(expiredIDs)))
	}
}

func (s *LifecycleScheduler) stepStaleReap(ctx context.Context) {
	s.reapRuns.Add(1)
	rep, err := s.svc.ReapStaleJobs(ctx, s.cfg.ReapConfig)
	if err != nil {
		s.reapErrors.Add(1)
		s.logger.Warn("stale_job_reap_transient_error", slog.String("error", err.Error()))
		return
	}
	if len(rep.ReapedJobs) > 0 {
		s.logger.Warn("stale_job_reap_completed", slog.Int("reaped_count", len(rep.ReapedJobs)))
	}
}

func (s *LifecycleScheduler) stepOrphanReap(ctx context.Context) {
	s.orphanRuns.Add(1)
	if s.mat != nil {
		reaped, err := s.mat.ReapOrphanedSecretDirs(ctx, s.repo.IsJobActive)
		if err != nil {
			s.orphanErrors.Add(1)
			s.logger.Warn("orphan_secret_reap_transient_error", slog.String("error", err.Error()))
		} else if len(reaped) > 0 {
			s.logger.Info("orphan_secret_reap_completed", slog.Int("removed_dirs", len(reaped)))
		}
	}
	if s.blobStore != nil && s.evidenceRepo != nil {
		rep, err := s.blobStore.ReapOrphans(ctx, s.cfg.EvidenceOrphanGrace, s.evidenceRepo.IsExecutionTerminal, s.evidenceRepo.IsBlobReferenced)
		if err != nil {
			s.orphanErrors.Add(1)
			s.logger.Warn("orphan_evidence_reap_transient_error", slog.String("error", err.Error()))
			return
		}
		if rep.RemovedBlobs > 0 || rep.RemovedStagingDirs > 0 {
			s.logger.Info("orphan_evidence_reap_completed",
				slog.Int("removed_staging_dirs", rep.RemovedStagingDirs),
				slog.Int("removed_blobs", rep.RemovedBlobs),
			)
		}
	}
}

func (s *LifecycleScheduler) stepRetentionSweep(ctx context.Context) {
	s.retentionRuns.Add(1)
	rep, err := evidence.SweepExpiredEvidence(ctx, s.retentionDB, s.retentionStorageDir, s.retentionDays, time.Now().UTC())
	if err != nil {
		s.retentionErrors.Add(1)
		s.logger.Warn("evidence_retention_sweep_error", slog.String("error", err.Error()))
		return
	}
	if len(rep.Errors) > 0 {
		s.retentionErrors.Add(int64(len(rep.Errors)))
	}
	if rep.DeletedFiles > 0 {
		s.retentionDeletedFiles.Add(int64(rep.DeletedFiles))
		s.logger.Info("evidence_retention_sweep_completed",
			slog.Int("scanned_rows", rep.ScannedRows),
			slog.Int("deleted_files", rep.DeletedFiles),
			slog.Int("skipped_files", rep.SkippedFiles),
			slog.String("cutoff_utc", rep.CutoffUTC),
		)
	}
}
