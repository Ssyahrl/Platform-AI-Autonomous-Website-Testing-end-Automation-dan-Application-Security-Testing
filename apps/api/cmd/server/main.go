// Command server runs the SENTRIQ Control Plane HTTP server.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/sentriq/sentriq/apps/api/internal/aimodel"
	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/feature"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/report"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/targetaccount"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "server startup/runtime error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.SlogLevel(),
	}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return runControlPlane(ctx, cfg, logger, nil, nil, nil)
}

// runControlPlane builds all Control Plane services, starts background execution lifecycle
// schedulers (approval sweeper, stale job reaper, orphaned secret directory reaper), runs the
// HTTP server until ctx is cancelled, and guarantees graceful scheduler shutdown before closing DB.
func runControlPlane(
	ctx context.Context,
	cfg config.Config,
	logger *slog.Logger,
	ln net.Listener,
	readyAddr chan<- string,
	schedulerStatsOut *func() execution.SchedulerStats,
) error {
	if logger == nil {
		logger = slog.Default()
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if err := cfg.ValidateAuth(); err != nil {
		return fmt.Errorf("invalid auth configuration: %w", err)
	}
	if err := cfg.ValidateVault(); err != nil {
		return fmt.Errorf("invalid vault configuration: %w", err)
	}
	vault, err := crypto.NewVaultFromBase64(cfg.MasterKey)
	if err != nil {
		return fmt.Errorf("init credential vault: %w", err)
	}
	ssrfPolicy, err := ssrf.NewIPPolicy(cfg.LabSubnetCIDR, cfg.WorkerInternalSubnetCIDR)
	if err != nil {
		return fmt.Errorf("init ssrf policy: %w", err)
	}
	localAIPolicy, err := ssrf.NewLocalAIPolicy(ssrfPolicy, cfg.LocalAIAllowedEndpoints)
	if err != nil {
		return fmt.Errorf("init local AI policy: %w", err)
	}

	db, err := database.Open(ctx, cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer func() {
		_ = db.Close()
	}()

	auditSvc, err := auditlog.New(db)
	if err != nil {
		return fmt.Errorf("init auditlog service: %w", err)
	}
	userRepo, err := user.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init user repository: %w", err)
	}
	tokenMgr, err := auth.NewTokenManager([]byte(cfg.JWTSecret))
	if err != nil {
		return fmt.Errorf("init jwt token manager: %w", err)
	}
	authSvc, err := auth.NewService(db, userRepo, auditSvc, tokenMgr)
	if err != nil {
		return fmt.Errorf("init auth service: %w", err)
	}
	projectRepo, err := project.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init project repository: %w", err)
	}
	projectSvc, err := project.NewService(db, projectRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init project service: %w", err)
	}
	targetRepo, err := target.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init target repository: %w", err)
	}
	scopeRepo, err := scope.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init scope repository: %w", err)
	}
	planRepo, err := plan.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init plan repository: %w", err)
	}
	approvalRepo, err := approval.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init approval repository: %w", err)
	}
	approvalSvc, err := approval.NewService(db, approvalRepo, planRepo, targetRepo, scopeRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init approval service: %w", err)
	}

	targetSvc, err := target.NewService(
		db, targetRepo, auditSvc, vault, ssrfPolicy,
		target.WithApprovalInvalidator(approvalSvc),
	)
	if err != nil {
		return fmt.Errorf("init target service: %w", err)
	}
	scopeSvc, err := scope.NewService(
		db, scopeRepo, targetRepo, auditSvc, ssrfPolicy,
		scope.WithApprovalInvalidator(approvalSvc),
	)
	if err != nil {
		return fmt.Errorf("init scope service: %w", err)
	}
	targetAccountRepo, err := targetaccount.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init targetaccount repository: %w", err)
	}
	targetAccountSvc, err := targetaccount.NewService(db, targetAccountRepo, targetRepo, scopeRepo, auditSvc, vault, ssrfPolicy)
	if err != nil {
		return fmt.Errorf("init targetaccount service: %w", err)
	}
	aiModelRepo, err := aimodel.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init aimodel repository: %w", err)
	}
	aiModelSvc, err := aimodel.NewService(
		db,
		aiModelRepo,
		auditSvc,
		vault,
		ssrfPolicy,
		localAIPolicy,
		aimodel.WithDefaultOllamaURL(cfg.OllamaBaseURL),
	)
	if err != nil {
		return fmt.Errorf("init aimodel service: %w", err)
	}
	featureRepo, err := feature.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init feature repository: %w", err)
	}
	featureSvc, err := feature.NewService(db, featureRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init feature service: %w", err)
	}
	planSvc, err := plan.NewService(
		db, planRepo, targetRepo, scopeRepo, auditSvc,
		plan.WithApprovalInvalidator(approvalSvc),
	)
	if err != nil {
		return fmt.Errorf("init plan service: %w", err)
	}
	testCaseRepo, err := testcase.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init testcase repository: %w", err)
	}
	testCaseSvc, err := testcase.NewService(
		db, testCaseRepo, planRepo, targetRepo, scopeRepo, auditSvc,
		testcase.WithApprovalInvalidator(approvalSvc),
	)
	if err != nil {
		return fmt.Errorf("init testcase service: %w", err)
	}

	rateLimiter := auth.NewLoginRateLimiter(auth.DefaultMaxLoginFailures, auth.DefaultLoginFailureWindow)
	authHandler := handlers.NewAuthHandler(authSvc, auditSvc, rateLimiter, cfg.CookieSecure, logger)
	auditHandler := handlers.NewAuditHandler(auditSvc, logger)
	projectHandler := handlers.NewProjectHandler(projectSvc, logger)
	targetHandler := handlers.NewTargetHandler(targetSvc, logger)
	scopeHandler := handlers.NewScopeHandler(scopeSvc, logger)
	targetAccountHandler := handlers.NewTargetAccountHandler(targetAccountSvc, logger)
	aiModelHandler := handlers.NewAIModelHandler(aiModelSvc, logger)
	featureHandler := handlers.NewFeatureHandler(featureSvc, logger)
	explorationRepo, err := exploration.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init exploration repository: %w", err)
	}
	explorationSvc, err := exploration.NewService(explorationRepo)
	if err != nil {
		return fmt.Errorf("init exploration service: %w", err)
	}
	explorationHandler := handlers.NewExplorationHandler(explorationSvc, logger)
	planHandler := handlers.NewPlanHandler(planSvc, logger)
	testCaseHandler := handlers.NewTestCaseHandler(testCaseSvc, logger)
	approvalHandler := handlers.NewApprovalHandler(approvalSvc, logger)

	execRepo, err := execution.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init execution repository: %w", err)
	}
	var workerTokenIssuer *execution.WorkerTokenIssuer
	if cfg.WorkerSigningPrivateKey != "" {
		workerTokenIssuer, err = execution.NewWorkerTokenIssuerFromBase64(cfg.WorkerSigningPrivateKey)
		if err != nil {
			return fmt.Errorf("init worker token issuer: %w", err)
		}
	} else if strings.EqualFold(cfg.Env, "production") {
		return fmt.Errorf("SENTRIQ_WORKER_SIGNING_PRIVATE_KEY is required when SENTRIQ_ENV=production")
	} else {
		workerTokenIssuer, err = execution.GenerateWorkerSigningKeyPair()
		if err != nil {
			return fmt.Errorf("generate ephemeral worker Ed25519 signing key: %w", err)
		}
		logger.Warn("worker_token_ephemeral_key_generated",
			slog.String("env", cfg.Env),
		)
	}

	blobStore, err := evidence.NewLocalFSStore(
		cfg.EvidenceStorageDir,
		evidence.WithExecutionQuota(cfg.EvidenceMaxExecutionBytes, cfg.EvidenceMaxArtifacts),
	)
	if err != nil {
		return fmt.Errorf("init evidence blob store: %w", err)
	}
	evidenceRepo, err := evidence.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init evidence repository: %w", err)
	}
	evidenceSvc, err := evidence.NewService(evidenceRepo, blobStore, auditSvc)
	if err != nil {
		return fmt.Errorf("init evidence service: %w", err)
	}
	defectRepo, err := defect.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init defect repository: %w", err)
	}
	defectSvc, err := defect.NewService(db, defectRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init defect service: %w", err)
	}
	secFindingRepo, err := securityfinding.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init securityfinding repository: %w", err)
	}
	secFindingSvc, err := securityfinding.NewService(db, secFindingRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init securityfinding service: %w", err)
	}
	srcAuditRepo, err := sourceaudit.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init sourceaudit repository: %w", err)
	}
	srcAuditSvc, err := sourceaudit.NewService(db, srcAuditRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init sourceaudit service: %w", err)
	}
	reportRepo, err := report.NewRepository(db)
	if err != nil {
		return fmt.Errorf("init report repository: %w", err)
	}
	reportSvc, err := report.NewService(db, reportRepo, auditSvc)
	if err != nil {
		return fmt.Errorf("init report service: %w", err)
	}

	execSvc, err := execution.NewService(
		db, execRepo, auditSvc,
		execution.WithApprovalExpirer(approvalSvc),
		execution.WithEnqueueDeps(approvalSvc, planRepo, targetRepo, scopeRepo),
		execution.WithWorkerTokenIssuer(workerTokenIssuer, cfg.WorkerTokenTTL),
		execution.WithEvidenceDeps(blobStore, evidenceRepo, cfg.EvidenceMaxResultBytes, cfg.EvidenceMaxFileSizeBytes, cfg.EvidenceMaxArtifacts),
		execution.WithDefectService(defectSvc),
	)
	if err != nil {
		return fmt.Errorf("init execution service: %w", err)
	}
	defer execSvc.Close()
	var matOpts []execution.MaterializerOption
	if cfg.AllowNonTmpfsSecrets && !strings.EqualFold(cfg.Env, "production") {
		matOpts = append(matOpts, execution.WithAllowNonTmpfsForTest(true))
	}
	secretMat, err := execution.NewFileSecretMaterializer(cfg.SecretStagingDir, vault, execRepo, matOpts...)
	if err != nil {
		return fmt.Errorf("init secret materializer: %w", err)
	}
	execScheduler, err := execution.NewLifecycleScheduler(
		execSvc,
		execRepo,
		secretMat,
		execution.SchedulerConfig{
			ApprovalSweepInterval: cfg.ApprovalSweepInterval,
			StaleReapInterval:     cfg.StaleReapInterval,
			OrphanReapInterval:    cfg.OrphanSecretReapInterval,
			EvidenceOrphanGrace:   cfg.EvidenceOrphanGrace,
			ReapConfig: execution.ReapConfig{
				HeartbeatTimeout: cfg.StaleHeartbeatTimeout,
				StartupGrace:     cfg.StaleStartupGrace,
			},
		},
		logger,
		execution.WithEvidenceOrphanReaper(blobStore, evidenceRepo),
	)
	if err != nil {
		return fmt.Errorf("init execution lifecycle scheduler: %w", err)
	}
	if schedulerStatsOut != nil {
		*schedulerStatsOut = execScheduler.Stats
	}

	var execMgr *execution.Manager
	var dockerRT *runtime.DockerRuntime
	if cfg.ExecutionManagerEnabled {
		auditObs, obsErr := execution.NewRuntimeAuditObserver(db, auditSvc)
		if obsErr != nil {
			return fmt.Errorf("init runtime audit observer: %w", obsErr)
		}
		dockerRT, err = runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
			DockerHost:             cfg.DockerHost,
			TLSVerify:              cfg.DockerTLSVerify,
			CertPath:               cfg.DockerCertPath,
			Production:             strings.EqualFold(cfg.Env, "production"),
			AllowedInternalNetwork: cfg.DockerInternalNetwork,
			MaxResourcePolicy: runtime.ResourcePolicy{
				CPUCores:    cfg.WorkerMaxCPUCores,
				MemoryMB:    cfg.WorkerMaxMemoryMB,
				PidsLimit:   cfg.WorkerMaxPidsLimit,
				TmpfsSizeMB: cfg.WorkerMaxTmpfsMB,
				StopTimeout: cfg.WorkerStopTimeout,
				LogMaxSize:  cfg.WorkerLogMaxSize,
				LogMaxFiles: cfg.WorkerLogMaxFiles,
			},
		}, runtime.WithLogger(logger), runtime.WithObserver(auditObs))
		if err != nil {
			return fmt.Errorf("init docker runtime: %w", err)
		}
		defer func() {
			_ = dockerRT.Close()
		}()

		dispatchOrch, orchErr := execution.NewDispatchOrchestrator(
			db, execRepo, auditSvc, secretMat,
			execution.WithDispatchEventBroker(execSvc.EventBroker()),
		)
		if orchErr != nil {
			return fmt.Errorf("init dispatch orchestrator: %w", orchErr)
		}
		workerUser := runtime.DefaultNonRootUser
		if uid := os.Getuid(); uid > 0 {
			workerUser = fmt.Sprintf("%d:%d", uid, os.Getgid())
		}
		execMgr, err = execution.NewManager(
			execSvc,
			execRepo,
			dispatchOrch,
			dockerRT,
			execution.ManagerConfig{
				WorkDir:            cfg.ExecutionWorkDir,
				WorkerUser:         workerUser,
				EgressProxyImage:   cfg.EgressProxyImage,
				CommandBuilder:     execution.DefaultCommandBuilder,
				LabNetwork:         cfg.DockerLabNetwork,
				ExternalNetwork:    cfg.DockerExternalNetwork,
				LabSubnetCIDR:      cfg.LabSubnetCIDR,
				ExternalSubnetCIDR: cfg.EgressExternalSubnetCIDR,
				PollInterval:       cfg.ExecutionPollInterval,
				HeavyConcurrency:   cfg.ExecutionHeavyConcurrency,
				LightConcurrency:   cfg.ExecutionLightConcurrency,
				StopTimeout:        cfg.WorkerStopTimeout,
				MaxResultBytes:     cfg.EvidenceMaxResultBytes,
				MaxArtifactBytes:   cfg.EvidenceMaxFileSizeBytes,
				MaxArtifacts:       cfg.EvidenceMaxArtifacts,
				MaxExecutionBytes:  cfg.EvidenceMaxExecutionBytes,
				WorkerImages: map[string]string{
					execution.WorkerPlaywright:  cfg.WorkerPlaywrightImage,
					execution.WorkerZAP:         cfg.WorkerZAPImage,
					execution.WorkerNuclei:      cfg.WorkerNucleiImage,
					execution.WorkerSourceAudit: cfg.WorkerSourceAuditImage,
					"pdf_renderer":              cfg.WorkerPDFRendererImage,
				},
			},
			logger,
		)
		if err != nil {
			return fmt.Errorf("init execution manager: %w", err)
		}
	}

	execHandler := handlers.NewExecutionHandler(execSvc, logger)
	evidenceHandler := handlers.NewEvidenceHandler(evidenceSvc, logger)
	defectHandler := handlers.NewDefectHandler(defectSvc, logger)
	secFindingHandler := handlers.NewSecurityFindingHandler(secFindingSvc, logger)
	srcAuditHandler := handlers.NewSourceAuditHandler(srcAuditSvc, logger)
	reportHandler := handlers.NewReportHandler(reportSvc, logger)
	workerIngestHandler := handlers.NewWorkerIngestHandler(execSvc, logger, cfg.EvidenceMaxResultBytes, cfg.EvidenceMaxFileSizeBytes)

	srv := httpapi.NewServerWithDeps(cfg, logger, httpapi.Dependencies{
		DB:                     db,
		AuthSvc:                authSvc,
		AuthHandler:            authHandler,
		AuditHandler:           auditHandler,
		ProjectHandler:         projectHandler,
		TargetHandler:          targetHandler,
		ScopeHandler:           scopeHandler,
		TargetAccountHandler:   targetAccountHandler,
		AIModelHandler:         aiModelHandler,
		FeatureHandler:         featureHandler,
		ExplorationHandler:     explorationHandler,
		PlanHandler:            planHandler,
		TestCaseHandler:        testCaseHandler,
		ApprovalHandler:        approvalHandler,
		ExecutionHandler:       execHandler,
		EvidenceHandler:        evidenceHandler,
		DefectHandler:          defectHandler,
		SecurityFindingHandler: secFindingHandler,
		SourceAuditHandler:     srcAuditHandler,
		ReportHandler:          reportHandler,
		WorkerTokenVerifier:    workerTokenIssuer.Verifier(),
		WorkerIngestHandler:    workerIngestHandler,
	})

	schedCtx, cancelSched := context.WithCancel(ctx)
	if err := execScheduler.Start(schedCtx); err != nil {
		cancelSched()
		return fmt.Errorf("start execution lifecycle scheduler: %w", err)
	}
	if execMgr != nil {
		if err := execMgr.Start(schedCtx); err != nil {
			cancelSched()
			execScheduler.Wait()
			return fmt.Errorf("start execution manager: %w", err)
		}
	}

	var srvErr error
	if ln != nil {
		srvErr = srv.RunWithListener(ctx, ln, readyAddr)
	} else {
		srvErr = srv.Run(ctx)
	}

	cancelSched()
	if execMgr != nil {
		execMgr.Wait()
	}
	execScheduler.Wait()
	return srvErr
}
