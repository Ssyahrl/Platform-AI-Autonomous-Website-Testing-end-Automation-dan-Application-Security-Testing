// Package config loads and validates runtime configuration for the SENTRIQ Control Plane.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

const (
	defaultHTTPHost            = "127.0.0.1"
	defaultHTTPPort            = 8090
	defaultReadTimeout         = 15 * time.Second
	defaultWriteTimeout        = 30 * time.Second
	defaultIdleTimeout         = 60 * time.Second
	defaultRequestTimeout      = 30 * time.Second
	defaultShutdownTimout      = 10 * time.Second
	defaultLogLevel            = "info"
	defaultEnv                 = "development"
	minJWTSecretLength         = 32
	defaultLabSubnetCIDR       = ssrf.DefaultLabSubnetCIDR
	defaultWorkerInternalCIDR  = ssrf.DefaultWorkerInternalSubnetCIDR
	defaultOllamaBaseURL       = "http://127.0.0.1:11434"
	defaultApprovalSweep       = 30 * time.Second
	defaultStaleReap           = 15 * time.Second
	defaultStaleHeartbeat      = 45 * time.Second
	defaultStaleStartupGrace   = 60 * time.Second
	defaultOrphanSecretReap    = 5 * time.Minute
	defaultSecretStagingSubdir = "sentriq-secrets"
	defaultEvidenceSubdir      = "sentriq-evidence"
	defaultEvidenceOrphanGrace = 15 * time.Minute
	defaultExecWorkSubdir      = "sentriq-exec-work"
	defaultExecPollInterval    = 1 * time.Second
	defaultEgressExternalCIDR  = "172.30.0.0/24"

	defaultPinnedEgressProxyImage = "sentriq/egress-proxy:0.1.0@sha256:5d3c639f429d5960191732d1a1e7d3cffe344d5391198d813cb24e4276dd4e8a"
	defaultPinnedPlaywrightImage  = "sentriq/automation-playwright:0.1.0@sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d"
	defaultPinnedZAPImage         = "sentriq/security-zap:0.1.0@sha256:99d41be94710f497ef3ce2a37b3ded5d0af3b533ff5e821accb37d708c0c7c44"
	defaultPinnedZAPActiveImage   = "sentriq/security-zap-active:0.1.0@sha256:a2b83bb65e38c7cdc1fffa1d08644e8950923b30377d7c670d2eff5cbd6b3227"
	defaultPinnedNucleiImage      = "sentriq/security-nuclei:0.1.0@sha256:3b0f814ddf2fbc25db74866f9d2815e1867a39852f16228f0b2839cd0818a055"
	defaultPinnedSourceAuditImage = "sentriq/source-audit:0.1.0@sha256:07ec235952b7b7daea68cb6a08a1912ee82baf5cdd231f86fbf30eccea30e95b"
	defaultPinnedWorkerBaseImage  = "sentriq/worker-base:0.1.0@sha256:e04d72451aaa8ab7e064cb418d6411cf13a38c9104921bd7dc7cee868aa9aae7"
	defaultPinnedPDFRendererImage = "sentriq/pdf-renderer:0.1.0@sha256:b5ad828d2da909c9d2c436cdc2b1902bb4e72175148400c79861290346a4f7d8"
	defaultPinnedExploitationImage = "sentriq/exploitation-worker:0.1.0@sha256:3068810c26a8690218e65aca1f41d0d44cfc7d74f1a88811a7a41cf9176e3d36"
)

var defaultDevAllowedOrigins = []string{
	"http://127.0.0.1:5173",
	"http://localhost:5173",
	"http://127.0.0.1:4173",
	"http://localhost:4173",
	"http://127.0.0.1:8090",
	"http://localhost:8090",
}

// Config holds validated Control Plane HTTP server, logging, database, and auth settings.
type Config struct {
	Env                       string
	HTTPHost                  string
	HTTPPort                  int
	ReadTimeout               time.Duration
	WriteTimeout              time.Duration
	IdleTimeout               time.Duration
	RequestTimeout            time.Duration
	ShutdownTimeout           time.Duration
	LogLevel                  string
	DBDSN                     string `json:"-"`
	JWTSecret                 string `json:"-"` // #nosec G117 -- runtime configuration field; never serialized or logged
	MasterKey                 string `json:"-"` // #nosec G117 -- runtime vault master key; never serialized or logged
	CookieSecure              bool
	AllowedOrigins            []string
	LabSubnetCIDR             string
	WorkerInternalSubnetCIDR  string
	OllamaBaseURL             string
	LocalAIAllowedEndpoints   []string
	AIVerifyTimeout           time.Duration
	AIVerifyLocalTimeout      time.Duration
	AIVerifyMaxRetries        int
	SecretStagingDir          string
	AllowNonTmpfsSecrets      bool
	ApprovalSweepInterval     time.Duration
	StaleReapInterval         time.Duration
	StaleHeartbeatTimeout     time.Duration
	StaleStartupGrace         time.Duration
	OrphanSecretReapInterval  time.Duration
	WorkerSigningPrivateKey   string `json:"-"` // #nosec G117 -- Ed25519 signing seed/key; never serialized or exposed to workers
	WorkerTokenTTL            time.Duration
	EvidenceStorageDir        string
	EvidenceMaxFileSizeBytes  int64
	EvidenceMaxExecutionBytes int64
	EvidenceMaxResultBytes    int64
	EvidenceMaxArtifacts      int
	EvidenceOrphanGrace       time.Duration
	DockerHost                string `json:"-"` // #nosec G117 -- Control Plane internal daemon address; never exposed to workers
	DockerInternalNetwork     string
	DockerTLSVerify           bool
	DockerCertPath            string
	WorkerMaxCPUCores         float64
	WorkerMaxMemoryMB         int64
	WorkerMaxPidsLimit        int64
	WorkerMaxTmpfsMB          int64
	WorkerStopTimeout         time.Duration
	WorkerLogMaxSize          string
	WorkerLogMaxFiles         int
	ExecutionManagerEnabled   bool
	ExecutionWorkDir          string
	ExecutionPollInterval     time.Duration
	ExecutionHeavyConcurrency int
	ExecutionLightConcurrency int
	EgressProxyImage          string
	DockerLabNetwork          string
	DockerExternalNetwork     string
	EgressExternalSubnetCIDR  string
	WorkerPlaywrightImage     string
	WorkerZAPImage            string
	WorkerZAPActiveImage      string
	WorkerNucleiImage         string
	WorkerSourceAuditImage    string
	WorkerPDFRendererImage    string
	WorkerExploitationImage   string
}

// Load reads configuration from process environment variables and validates it.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv reads configuration using the supplied lookup function and validates it.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{
		Env:                       defaultEnv,
		HTTPHost:                  defaultHTTPHost,
		HTTPPort:                  defaultHTTPPort,
		ReadTimeout:               defaultReadTimeout,
		WriteTimeout:              defaultWriteTimeout,
		IdleTimeout:               defaultIdleTimeout,
		RequestTimeout:            defaultRequestTimeout,
		ShutdownTimeout:           defaultShutdownTimout,
		LogLevel:                  defaultLogLevel,
		LabSubnetCIDR:             defaultLabSubnetCIDR,
		WorkerInternalSubnetCIDR:  defaultWorkerInternalCIDR,
		SecretStagingDir:          filepath.Join(os.TempDir(), defaultSecretStagingSubdir),
		ApprovalSweepInterval:     defaultApprovalSweep,
		StaleReapInterval:         defaultStaleReap,
		StaleHeartbeatTimeout:     defaultStaleHeartbeat,
		StaleStartupGrace:         defaultStaleStartupGrace,
		OrphanSecretReapInterval:  defaultOrphanSecretReap,
		WorkerTokenTTL:            execution.DefaultWorkerTokenTTL,
		EvidenceStorageDir:        filepath.Join(os.TempDir(), defaultEvidenceSubdir),
		EvidenceMaxFileSizeBytes:  execution.DefaultMaxArtifactBytes,
		EvidenceMaxExecutionBytes: execution.DefaultMaxExecutionEvidenceBytes,
		EvidenceMaxResultBytes:    execution.DefaultMaxResultPayloadBytes,
		EvidenceMaxArtifacts:      execution.DefaultMaxArtifactsPerResult,
		EvidenceOrphanGrace:       defaultEvidenceOrphanGrace,
		DockerInternalNetwork:     runtime.DefaultWorkerInternalNetwork,
		WorkerMaxCPUCores:         runtime.MaxServerCPUCores,
		WorkerMaxMemoryMB:         runtime.MaxServerMemoryMB,
		WorkerMaxPidsLimit:        runtime.MaxServerPidsLimit,
		WorkerMaxTmpfsMB:          runtime.MaxServerTmpfsSizeMB,
		WorkerStopTimeout:         runtime.DefaultStopTimeout,
		WorkerLogMaxSize:          runtime.DefaultLogMaxSize,
		WorkerLogMaxFiles:         runtime.DefaultLogMaxFiles,
		ExecutionWorkDir:          filepath.Join(os.TempDir(), defaultExecWorkSubdir),
		ExecutionPollInterval:     defaultExecPollInterval,
		AIVerifyTimeout:           15 * time.Second,
		AIVerifyLocalTimeout:      45 * time.Second,
		AIVerifyMaxRetries:        1,
		ExecutionHeavyConcurrency: execution.DefaultHeavyConcurrency,
		ExecutionLightConcurrency: execution.DefaultLightConcurrency,
		EgressProxyImage:          defaultPinnedEgressProxyImage,
		DockerLabNetwork:          runtime.DefaultLabTargetsNetwork,
		DockerExternalNetwork:     runtime.DefaultEgressExternalNetwork,
		EgressExternalSubnetCIDR:  defaultEgressExternalCIDR,
		WorkerPlaywrightImage:     defaultPinnedPlaywrightImage,
		WorkerZAPImage:            defaultPinnedZAPImage,
		WorkerZAPActiveImage:      defaultPinnedZAPActiveImage,
		WorkerNucleiImage:         defaultPinnedNucleiImage,
		WorkerSourceAuditImage:    defaultPinnedSourceAuditImage,
		WorkerPDFRendererImage:    defaultPinnedPDFRendererImage,
		WorkerExploitationImage:   defaultPinnedExploitationImage,
	}

	if env := strings.TrimSpace(getenv("SENTRIQ_ENV")); env != "" {
		cfg.Env = strings.ToLower(env)
	}

	// Backward-compatible fallback if SENTRIQ_SERVER_ADDR is provided without split host/port vars.
	if addr := strings.TrimSpace(getenv("SENTRIQ_SERVER_ADDR")); addr != "" {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_SERVER_ADDR %q: %w", addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return Config{}, fmt.Errorf("invalid port in SENTRIQ_SERVER_ADDR %q: %w", addr, err)
		}
		cfg.HTTPHost = host
		cfg.HTTPPort = port
	}

	if host := getenv("SENTRIQ_HTTP_HOST"); host != "" {
		cfg.HTTPHost = strings.TrimSpace(host)
	}

	if portStr := strings.TrimSpace(getenv("SENTRIQ_HTTP_PORT")); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_HTTP_PORT %q: %w", portStr, err)
		}
		cfg.HTTPPort = port
	}

	var err error
	if cfg.ReadTimeout, err = parseDurationEnv(getenv, "SENTRIQ_HTTP_READ_TIMEOUT", cfg.ReadTimeout); err != nil {
		return Config{}, err
	}
	if cfg.WriteTimeout, err = parseDurationEnv(getenv, "SENTRIQ_HTTP_WRITE_TIMEOUT", cfg.WriteTimeout); err != nil {
		return Config{}, err
	}
	if cfg.IdleTimeout, err = parseDurationEnv(getenv, "SENTRIQ_HTTP_IDLE_TIMEOUT", cfg.IdleTimeout); err != nil {
		return Config{}, err
	}
	if cfg.RequestTimeout, err = parseDurationEnv(getenv, "SENTRIQ_HTTP_REQUEST_TIMEOUT", cfg.RequestTimeout); err != nil {
		return Config{}, err
	}
	if cfg.ShutdownTimeout, err = parseDurationEnv(getenv, "SENTRIQ_SHUTDOWN_TIMEOUT", cfg.ShutdownTimeout); err != nil {
		return Config{}, err
	}
	if stagingDir := strings.TrimSpace(getenv("SENTRIQ_SECRET_STAGING_DIR")); stagingDir != "" {
		cfg.SecretStagingDir = stagingDir
	}
	if rawAllowNonTmpfs := strings.TrimSpace(getenv("SENTRIQ_ALLOW_NON_TMPFS_SECRETS")); rawAllowNonTmpfs != "" {
		parsedBool, err := strconv.ParseBool(rawAllowNonTmpfs)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_ALLOW_NON_TMPFS_SECRETS %q: %w", rawAllowNonTmpfs, err)
		}
		if cfg.Env == "production" && parsedBool {
			return Config{}, errors.New("SENTRIQ_ALLOW_NON_TMPFS_SECRETS cannot be true when SENTRIQ_ENV=production")
		}
		cfg.AllowNonTmpfsSecrets = parsedBool
	}
	if cfg.ApprovalSweepInterval, err = parseDurationEnv(getenv, "SENTRIQ_APPROVAL_SWEEP_INTERVAL", cfg.ApprovalSweepInterval); err != nil {
		return Config{}, err
	}
	if cfg.StaleReapInterval, err = parseDurationEnv(getenv, "SENTRIQ_STALE_REAP_INTERVAL", cfg.StaleReapInterval); err != nil {
		return Config{}, err
	}
	if cfg.StaleHeartbeatTimeout, err = parseDurationEnv(getenv, "SENTRIQ_STALE_HEARTBEAT_TIMEOUT", cfg.StaleHeartbeatTimeout); err != nil {
		return Config{}, err
	}
	if cfg.StaleStartupGrace, err = parseDurationEnv(getenv, "SENTRIQ_STALE_STARTUP_GRACE", cfg.StaleStartupGrace); err != nil {
		return Config{}, err
	}
	if cfg.OrphanSecretReapInterval, err = parseDurationEnv(getenv, "SENTRIQ_ORPHAN_SECRET_REAP_INTERVAL", cfg.OrphanSecretReapInterval); err != nil {
		return Config{}, err
	}
	cfg.WorkerSigningPrivateKey = strings.TrimSpace(getenv("SENTRIQ_WORKER_SIGNING_PRIVATE_KEY"))
	if cfg.WorkerTokenTTL, err = parseDurationEnv(getenv, "SENTRIQ_WORKER_TOKEN_TTL", cfg.WorkerTokenTTL); err != nil {
		return Config{}, err
	}
	if evDir := strings.TrimSpace(getenv("SENTRIQ_EVIDENCE_STORAGE_DIR")); evDir != "" {
		cfg.EvidenceStorageDir = evDir
	}
	if rawEvMax := strings.TrimSpace(getenv("SENTRIQ_EVIDENCE_MAX_FILE_BYTES")); rawEvMax != "" {
		v, err := strconv.ParseInt(rawEvMax, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EVIDENCE_MAX_FILE_BYTES %q: %w", rawEvMax, err)
		}
		cfg.EvidenceMaxFileSizeBytes = v
	}
	if rawExecMax := strings.TrimSpace(getenv("SENTRIQ_EVIDENCE_MAX_EXECUTION_BYTES")); rawExecMax != "" {
		v, err := strconv.ParseInt(rawExecMax, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EVIDENCE_MAX_EXECUTION_BYTES %q: %w", rawExecMax, err)
		}
		cfg.EvidenceMaxExecutionBytes = v
	}
	if rawResMax := strings.TrimSpace(getenv("SENTRIQ_EVIDENCE_MAX_RESULT_BYTES")); rawResMax != "" {
		v, err := strconv.ParseInt(rawResMax, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EVIDENCE_MAX_RESULT_BYTES %q: %w", rawResMax, err)
		}
		cfg.EvidenceMaxResultBytes = v
	}
	if rawMaxArts := strings.TrimSpace(getenv("SENTRIQ_EVIDENCE_MAX_ARTIFACTS")); rawMaxArts != "" {
		v, err := strconv.Atoi(rawMaxArts)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EVIDENCE_MAX_ARTIFACTS %q: %w", rawMaxArts, err)
		}
		cfg.EvidenceMaxArtifacts = v
	}
	if cfg.EvidenceOrphanGrace, err = parseDurationEnv(getenv, "SENTRIQ_EVIDENCE_ORPHAN_GRACE", cfg.EvidenceOrphanGrace); err != nil {
		return Config{}, err
	}
	cfg.DockerHost = strings.TrimSpace(getenv("SENTRIQ_DOCKER_HOST"))
	if cfg.DockerHost == "" {
		cfg.DockerHost = strings.TrimSpace(getenv("DOCKER_HOST"))
	}
	if netName := strings.TrimSpace(getenv("SENTRIQ_DOCKER_INTERNAL_NET")); netName != "" {
		cfg.DockerInternalNetwork = netName
	}
	if rawTLS := strings.TrimSpace(getenv("SENTRIQ_DOCKER_TLS_VERIFY")); rawTLS != "" {
		v, err := strconv.ParseBool(rawTLS)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_DOCKER_TLS_VERIFY %q: %w", rawTLS, err)
		}
		cfg.DockerTLSVerify = v
	} else if strings.TrimSpace(getenv("DOCKER_TLS_VERIFY")) == "1" {
		cfg.DockerTLSVerify = true
	}
	cfg.DockerCertPath = strings.TrimSpace(getenv("SENTRIQ_DOCKER_CERT_PATH"))
	if cfg.DockerCertPath == "" {
		cfg.DockerCertPath = strings.TrimSpace(getenv("DOCKER_CERT_PATH"))
	}
	if err := cCheckDockerEnvConsistency(cfg, getenv); err != nil {
		return Config{}, err
	}
	if rawCPU := strings.TrimSpace(getenv("SENTRIQ_WORKER_MAX_CPU_CORES")); rawCPU != "" {
		v, err := strconv.ParseFloat(rawCPU, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_WORKER_MAX_CPU_CORES %q: %w", rawCPU, err)
		}
		cfg.WorkerMaxCPUCores = v
	}
	if rawMem := strings.TrimSpace(getenv("SENTRIQ_WORKER_MAX_MEMORY_MB")); rawMem != "" {
		v, err := strconv.ParseInt(rawMem, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_WORKER_MAX_MEMORY_MB %q: %w", rawMem, err)
		}
		cfg.WorkerMaxMemoryMB = v
	}
	if rawPids := strings.TrimSpace(getenv("SENTRIQ_WORKER_MAX_PIDS_LIMIT")); rawPids != "" {
		v, err := strconv.ParseInt(rawPids, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_WORKER_MAX_PIDS_LIMIT %q: %w", rawPids, err)
		}
		cfg.WorkerMaxPidsLimit = v
	}
	if rawTmpfs := strings.TrimSpace(getenv("SENTRIQ_WORKER_MAX_TMPFS_MB")); rawTmpfs != "" {
		v, err := strconv.ParseInt(rawTmpfs, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_WORKER_MAX_TMPFS_MB %q: %w", rawTmpfs, err)
		}
		cfg.WorkerMaxTmpfsMB = v
	}
	if cfg.WorkerStopTimeout, err = parseDurationEnv(getenv, "SENTRIQ_WORKER_STOP_TIMEOUT", cfg.WorkerStopTimeout); err != nil {
		return Config{}, err
	}
	if logSize := strings.TrimSpace(getenv("SENTRIQ_WORKER_LOG_MAX_SIZE")); logSize != "" {
		cfg.WorkerLogMaxSize = logSize
	}
	if rawLogFiles := strings.TrimSpace(getenv("SENTRIQ_WORKER_LOG_MAX_FILES")); rawLogFiles != "" {
		v, err := strconv.Atoi(rawLogFiles)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_WORKER_LOG_MAX_FILES %q: %w", rawLogFiles, err)
		}
		cfg.WorkerLogMaxFiles = v
	}
	if rawExecMgr := strings.TrimSpace(getenv("SENTRIQ_EXECUTION_MANAGER_ENABLED")); rawExecMgr != "" {
		v, err := strconv.ParseBool(rawExecMgr)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EXECUTION_MANAGER_ENABLED %q: %w", rawExecMgr, err)
		}
		cfg.ExecutionManagerEnabled = v
	} else if strings.EqualFold(cfg.Env, "development") {
		// Standard local development enables the Execution Manager by default so queued jobs
		// do not stall silently; test and production remain explicit opt-in.
		cfg.ExecutionManagerEnabled = true
	}
	if execWorkDir := strings.TrimSpace(getenv("SENTRIQ_EXECUTION_WORK_DIR")); execWorkDir != "" {
		cfg.ExecutionWorkDir = execWorkDir
	}
	if cfg.ExecutionPollInterval, err = parseDurationEnv(getenv, "SENTRIQ_EXECUTION_POLL_INTERVAL", cfg.ExecutionPollInterval); err != nil {
		return Config{}, err
	}
	if rawHeavy := strings.TrimSpace(getenv("SENTRIQ_EXECUTION_HEAVY_CONCURRENCY")); rawHeavy != "" {
		v, err := strconv.Atoi(rawHeavy)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EXECUTION_HEAVY_CONCURRENCY %q: %w", rawHeavy, err)
		}
		cfg.ExecutionHeavyConcurrency = v
	}
	if rawLight := strings.TrimSpace(getenv("SENTRIQ_EXECUTION_LIGHT_CONCURRENCY")); rawLight != "" {
		v, err := strconv.Atoi(rawLight)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_EXECUTION_LIGHT_CONCURRENCY %q: %w", rawLight, err)
		}
		cfg.ExecutionLightConcurrency = v
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_EGRESS_PROXY_IMAGE")); img != "" {
		cfg.EgressProxyImage = img
	}
	if netName := strings.TrimSpace(getenv("SENTRIQ_DOCKER_LAB_NET")); netName != "" {
		cfg.DockerLabNetwork = netName
	}
	if netName := strings.TrimSpace(getenv("SENTRIQ_DOCKER_EXTERNAL_NET")); netName != "" {
		cfg.DockerExternalNetwork = netName
	}
	if extCIDR := strings.TrimSpace(getenv("SENTRIQ_EGRESS_EXTERNAL_SUBNET_CIDR")); extCIDR != "" {
		cfg.EgressExternalSubnetCIDR = extCIDR
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_PLAYWRIGHT_IMAGE")); img != "" {
		cfg.WorkerPlaywrightImage = img
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_ZAP_IMAGE")); img != "" {
		cfg.WorkerZAPImage = img
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_ZAP_ACTIVE_IMAGE")); img != "" {
		cfg.WorkerZAPActiveImage = img
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_NUCLEI_IMAGE")); img != "" {
		cfg.WorkerNucleiImage = img
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_SOURCE_AUDIT_IMAGE")); img != "" {
		cfg.WorkerSourceAuditImage = img
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_PDF_RENDERER_IMAGE")); img != "" {
		cfg.WorkerPDFRendererImage = img
	}
	if img := strings.TrimSpace(getenv("SENTRIQ_WORKER_EXPLOITATION_IMAGE")); img != "" {
		cfg.WorkerExploitationImage = img
	}

	if lvl := strings.TrimSpace(getenv("SENTRIQ_LOG_LEVEL")); lvl != "" {
		cfg.LogLevel = strings.ToLower(lvl)
	}

	cfg.DBDSN = strings.TrimSpace(getenv("SENTRIQ_DB_DSN"))
	cfg.JWTSecret = strings.TrimSpace(getenv("SENTRIQ_JWT_SECRET"))
	cfg.MasterKey = strings.TrimSpace(getenv("SENTRIQ_MASTER_KEY"))
	if labCIDR := strings.TrimSpace(getenv("SENTRIQ_LAB_SUBNET_CIDR")); labCIDR != "" {
		cfg.LabSubnetCIDR = labCIDR
	}
	if workerCIDR := strings.TrimSpace(getenv("SENTRIQ_WORKER_SUBNET_CIDR")); workerCIDR != "" {
		cfg.WorkerInternalSubnetCIDR = workerCIDR
	}

	rawOllama := strings.TrimSpace(getenv("SENTRIQ_OLLAMA_BASE_URL"))
	if rawOllama != "" {
		cfg.OllamaBaseURL = rawOllama
	} else if cfg.Env != "production" {
		cfg.OllamaBaseURL = defaultOllamaBaseURL
	}

	if rawLocalAI := strings.TrimSpace(getenv("SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS")); rawLocalAI != "" {
		for _, part := range strings.Split(rawLocalAI, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.LocalAIAllowedEndpoints = append(cfg.LocalAIAllowedEndpoints, trimmed)
			}
		}
	} else if cfg.Env != "production" {
		cfg.LocalAIAllowedEndpoints = append([]string(nil), ssrf.DefaultLocalAIAllowedEndpoints...)
	}
	if cfg.OllamaBaseURL != "" {
		cfg.LocalAIAllowedEndpoints = append(cfg.LocalAIAllowedEndpoints, cfg.OllamaBaseURL)
	}
	if cfg.AIVerifyTimeout, err = parseDurationEnv(getenv, "SENTRIQ_AI_VERIFY_TIMEOUT", cfg.AIVerifyTimeout); err != nil {
		return Config{}, err
	}
	if cfg.AIVerifyLocalTimeout, err = parseDurationEnv(getenv, "SENTRIQ_AI_VERIFY_LOCAL_TIMEOUT", cfg.AIVerifyLocalTimeout); err != nil {
		return Config{}, err
	}
	if rawRetries := strings.TrimSpace(getenv("SENTRIQ_AI_VERIFY_MAX_RETRIES")); rawRetries != "" {
		n, pErr := strconv.Atoi(rawRetries)
		if pErr != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_AI_VERIFY_MAX_RETRIES %q: %w", rawRetries, pErr)
		}
		cfg.AIVerifyMaxRetries = n
	}

	cfg.CookieSecure = cfg.Env == "production"
	if rawSecure := strings.TrimSpace(getenv("SENTRIQ_COOKIE_SECURE")); rawSecure != "" {
		parsedBool, err := strconv.ParseBool(rawSecure)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SENTRIQ_COOKIE_SECURE %q: %w", rawSecure, err)
		}
		if cfg.Env == "production" && !parsedBool {
			return Config{}, errors.New("SENTRIQ_COOKIE_SECURE cannot be false when SENTRIQ_ENV=production")
		}
		cfg.CookieSecure = parsedBool
	}

	if rawOrigins := strings.TrimSpace(getenv("SENTRIQ_ALLOWED_ORIGINS")); rawOrigins != "" {
		origins, err := parseAllowedOrigins(rawOrigins)
		if err != nil {
			return Config{}, err
		}
		cfg.AllowedOrigins = origins
	} else if cfg.Env != "production" {
		cfg.AllowedOrigins = append([]string(nil), defaultDevAllowedOrigins...)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validate checks all fields for safe, non-ambiguous runtime bounds.
func (c Config) Validate() error {
	switch strings.ToLower(c.Env) {
	case "", "development", "test", "production":
	default:
		return fmt.Errorf("SENTRIQ_ENV %q must be one of: development, test, production", c.Env)
	}
	if strings.EqualFold(c.Env, "production") && !c.CookieSecure {
		return errors.New("CookieSecure must be true in production")
	}
	if strings.TrimSpace(c.HTTPHost) == "" {
		return errors.New("SENTRIQ_HTTP_HOST must not be empty")
	}
	if strings.ContainsAny(c.HTTPHost, " \t\r\n/") {
		return fmt.Errorf("SENTRIQ_HTTP_HOST %q contains invalid characters", c.HTTPHost)
	}
	if _, err := netip.ParseAddr(c.HTTPHost); err != nil && strings.Contains(c.HTTPHost, ":") {
		return fmt.Errorf("SENTRIQ_HTTP_HOST %q is not a valid IP or hostname", c.HTTPHost)
	}
	if c.HTTPPort < 1 || c.HTTPPort > 65535 {
		return fmt.Errorf("SENTRIQ_HTTP_PORT %d must be between 1 and 65535", c.HTTPPort)
	}
	if c.ReadTimeout <= 0 {
		return fmt.Errorf("SENTRIQ_HTTP_READ_TIMEOUT (%s) must be greater than 0", c.ReadTimeout)
	}
	if c.WriteTimeout <= 0 {
		return fmt.Errorf("SENTRIQ_HTTP_WRITE_TIMEOUT (%s) must be greater than 0", c.WriteTimeout)
	}
	if c.IdleTimeout <= 0 {
		return fmt.Errorf("SENTRIQ_HTTP_IDLE_TIMEOUT (%s) must be greater than 0", c.IdleTimeout)
	}
	if c.RequestTimeout <= 0 {
		return fmt.Errorf("SENTRIQ_HTTP_REQUEST_TIMEOUT (%s) must be greater than 0", c.RequestTimeout)
	}
	if c.ShutdownTimeout <= 0 {
		return fmt.Errorf("SENTRIQ_SHUTDOWN_TIMEOUT (%s) must be greater than 0", c.ShutdownTimeout)
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("SENTRIQ_LOG_LEVEL %q must be one of: debug, info, warn, error", c.LogLevel)
	}
	if c.JWTSecret != "" && len(c.JWTSecret) < minJWTSecretLength {
		return fmt.Errorf("SENTRIQ_JWT_SECRET must be at least %d bytes", minJWTSecretLength)
	}
	if c.MasterKey != "" && c.MasterKey != "REPLACE_WITH_BASE64_32_BYTE_KEY" {
		rawKey, err := crypto.DecodeMasterKey(c.MasterKey)
		if err != nil {
			return fmt.Errorf("SENTRIQ_MASTER_KEY invalid: %w", err)
		}
		crypto.ZeroBytes(rawKey)
	}
	for _, origin := range c.AllowedOrigins {
		if _, err := normalizeOrigin(origin); err != nil {
			return err
		}
	}
	ipPolicy, err := ssrf.NewIPPolicy(c.LabSubnetCIDR, c.WorkerInternalSubnetCIDR)
	if err != nil {
		return fmt.Errorf("invalid SSRF subnet configuration: %w", err)
	}
	localPolicy, err := ssrf.NewLocalAIPolicy(ipPolicy, c.LocalAIAllowedEndpoints)
	if err != nil {
		return fmt.Errorf("invalid SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS configuration: %w", err)
	}
	if strings.TrimSpace(c.OllamaBaseURL) != "" {
		if _, err := ssrf.ValidateLocalAIURL(c.OllamaBaseURL, localPolicy); err != nil {
			return fmt.Errorf("invalid SENTRIQ_OLLAMA_BASE_URL %q: %w", c.OllamaBaseURL, err)
		}
	}
	if strings.EqualFold(c.Env, "production") && c.AllowNonTmpfsSecrets {
		return errors.New("SENTRIQ_ALLOW_NON_TMPFS_SECRETS cannot be true when SENTRIQ_ENV=production")
	}
	if strings.TrimSpace(c.SecretStagingDir) == "" {
		return errors.New("SENTRIQ_SECRET_STAGING_DIR must not be empty")
	}
	if c.ApprovalSweepInterval < execution.MinPollInterval {
		return fmt.Errorf("SENTRIQ_APPROVAL_SWEEP_INTERVAL (%s) must be >= %s", c.ApprovalSweepInterval, execution.MinPollInterval)
	}
	if c.StaleReapInterval < execution.MinPollInterval {
		return fmt.Errorf("SENTRIQ_STALE_REAP_INTERVAL (%s) must be >= %s", c.StaleReapInterval, execution.MinPollInterval)
	}
	if c.OrphanSecretReapInterval < execution.MinPollInterval {
		return fmt.Errorf("SENTRIQ_ORPHAN_SECRET_REAP_INTERVAL (%s) must be >= %s", c.OrphanSecretReapInterval, execution.MinPollInterval)
	}
	if c.StaleHeartbeatTimeout <= 0 {
		return fmt.Errorf("SENTRIQ_STALE_HEARTBEAT_TIMEOUT (%s) must be greater than 0", c.StaleHeartbeatTimeout)
	}
	if c.StaleStartupGrace <= 0 {
		return fmt.Errorf("SENTRIQ_STALE_STARTUP_GRACE (%s) must be greater than 0", c.StaleStartupGrace)
	}
	if c.WorkerSigningPrivateKey != "" {
		if _, err := execution.DecodeWorkerPrivateKeyBase64(c.WorkerSigningPrivateKey); err != nil {
			return fmt.Errorf("SENTRIQ_WORKER_SIGNING_PRIVATE_KEY invalid: %w", err)
		}
	}
	if c.WorkerTokenTTL <= 0 || c.WorkerTokenTTL > execution.MaxWorkerTokenTTL {
		return fmt.Errorf("SENTRIQ_WORKER_TOKEN_TTL (%s) must be > 0 and <= %s", c.WorkerTokenTTL, execution.MaxWorkerTokenTTL)
	}
	if strings.TrimSpace(c.EvidenceStorageDir) == "" || !filepath.IsAbs(filepath.Clean(c.EvidenceStorageDir)) {
		return errors.New("SENTRIQ_EVIDENCE_STORAGE_DIR must be a non-empty absolute path")
	}
	if c.EvidenceMaxFileSizeBytes <= 0 {
		return fmt.Errorf("SENTRIQ_EVIDENCE_MAX_FILE_BYTES (%d) must be greater than 0", c.EvidenceMaxFileSizeBytes)
	}
	if c.EvidenceMaxExecutionBytes <= 0 {
		return fmt.Errorf("SENTRIQ_EVIDENCE_MAX_EXECUTION_BYTES (%d) must be greater than 0", c.EvidenceMaxExecutionBytes)
	}
	if c.EvidenceMaxResultBytes <= 0 {
		return fmt.Errorf("SENTRIQ_EVIDENCE_MAX_RESULT_BYTES (%d) must be greater than 0", c.EvidenceMaxResultBytes)
	}
	if c.EvidenceMaxArtifacts <= 0 {
		return fmt.Errorf("SENTRIQ_EVIDENCE_MAX_ARTIFACTS (%d) must be greater than 0", c.EvidenceMaxArtifacts)
	}
	if c.EvidenceOrphanGrace <= 0 {
		return fmt.Errorf("SENTRIQ_EVIDENCE_ORPHAN_GRACE (%s) must be greater than 0", c.EvidenceOrphanGrace)
	}
	if c.AIVerifyTimeout < time.Second || c.AIVerifyTimeout > 120*time.Second {
		return fmt.Errorf("SENTRIQ_AI_VERIFY_TIMEOUT (%s) must be between 1s and 120s", c.AIVerifyTimeout)
	}
	if c.AIVerifyLocalTimeout < time.Second || c.AIVerifyLocalTimeout > 120*time.Second {
		return fmt.Errorf("SENTRIQ_AI_VERIFY_LOCAL_TIMEOUT (%s) must be between 1s and 120s", c.AIVerifyLocalTimeout)
	}
	if c.AIVerifyMaxRetries < 0 || c.AIVerifyMaxRetries > 2 {
		return fmt.Errorf("SENTRIQ_AI_VERIFY_MAX_RETRIES (%d) must be between 0 and 2", c.AIVerifyMaxRetries)
	}
	if err := c.validateRuntimeConfig(); err != nil {
		return err
	}
	return nil
}

func (c Config) validateRuntimeConfig() error {
	switch strings.ToLower(strings.TrimSpace(c.DockerInternalNetwork)) {
	case "", "host", "bridge", "default", "none":
		return fmt.Errorf("SENTRIQ_DOCKER_INTERNAL_NET %q must name an isolated internal bridge network", c.DockerInternalNetwork)
	}
	if _, err := runtime.ResolveAndValidateDockerDaemonConfig(runtime.DockerDaemonSettings{
		DockerHost: c.DockerHost,
		TLSVerify:  c.DockerTLSVerify,
		CertPath:   c.DockerCertPath,
		Production: strings.EqualFold(c.Env, "production"),
	}, nil); err != nil {
		return err
	}
	if _, err := runtime.ValidateResourcePolicy(runtime.ResourcePolicy{
		CPUCores:    c.WorkerMaxCPUCores,
		MemoryMB:    c.WorkerMaxMemoryMB,
		PidsLimit:   c.WorkerMaxPidsLimit,
		TmpfsSizeMB: c.WorkerMaxTmpfsMB,
		StopTimeout: c.WorkerStopTimeout,
		LogMaxSize:  c.WorkerLogMaxSize,
		LogMaxFiles: c.WorkerLogMaxFiles,
	}, runtime.ServerMaxResourcePolicy()); err != nil {
		return fmt.Errorf("invalid worker runtime resource policy: %w", err)
	}
	if strings.TrimSpace(c.ExecutionWorkDir) == "" || !filepath.IsAbs(filepath.Clean(c.ExecutionWorkDir)) {
		return errors.New("SENTRIQ_EXECUTION_WORK_DIR must be a non-empty absolute path")
	}
	if c.ExecutionPollInterval <= 0 {
		return fmt.Errorf("SENTRIQ_EXECUTION_POLL_INTERVAL (%s) must be greater than 0", c.ExecutionPollInterval)
	}
	if c.ExecutionHeavyConcurrency < 1 || c.ExecutionLightConcurrency < 1 {
		return errors.New("execution heavy/light concurrencies must be >= 1")
	}
	if _, err := netip.ParsePrefix(strings.TrimSpace(c.EgressExternalSubnetCIDR)); err != nil {
		return fmt.Errorf("invalid SENTRIQ_EGRESS_EXTERNAL_SUBNET_CIDR %q: %w", c.EgressExternalSubnetCIDR, err)
	}
	for name, img := range map[string]string{
		"SENTRIQ_EGRESS_PROXY_IMAGE":        c.EgressProxyImage,
		"SENTRIQ_WORKER_PLAYWRIGHT_IMAGE":   c.WorkerPlaywrightImage,
		"SENTRIQ_WORKER_ZAP_IMAGE":          c.WorkerZAPImage,
		"SENTRIQ_WORKER_ZAP_ACTIVE_IMAGE":   c.WorkerZAPActiveImage,
		"SENTRIQ_WORKER_NUCLEI_IMAGE":       c.WorkerNucleiImage,
		"SENTRIQ_WORKER_SOURCE_AUDIT_IMAGE": c.WorkerSourceAuditImage,
		"SENTRIQ_WORKER_PDF_RENDERER_IMAGE": c.WorkerPDFRendererImage,
		"SENTRIQ_WORKER_EXPLOITATION_IMAGE": c.WorkerExploitationImage,
	} {
		if _, err := runtime.ParsePinnedImage(img); err != nil {
			return fmt.Errorf("invalid pinned %s (%q): %w", name, img, err)
		}
	}
	return nil
}

// ValidateAuth enforces that PostgreSQL and JWT signing secrets are configured
// and non-placeholder when running the authenticated Control Plane server.
func (c Config) ValidateAuth() error {
	if strings.TrimSpace(c.DBDSN) == "" {
		return errors.New("SENTRIQ_DB_DSN is required for Control Plane authentication")
	}
	if len(c.JWTSecret) < minJWTSecretLength {
		return fmt.Errorf("SENTRIQ_JWT_SECRET is required and must be at least %d bytes", minJWTSecretLength)
	}
	if c.JWTSecret == "REPLACE_WITH_RANDOM_64_CHAR_SECRET" {
		return errors.New("SENTRIQ_JWT_SECRET must not use the example placeholder value")
	}
	return nil
}

// ValidateVault enforces that SENTRIQ_MASTER_KEY is configured, non-placeholder,
// and decodes to a valid non-zero 32-byte AES-256 key.
func (c Config) ValidateVault() error {
	rawKey, err := crypto.DecodeMasterKey(c.MasterKey)
	if err != nil {
		return fmt.Errorf("SENTRIQ_MASTER_KEY is required and must decode to a non-zero 32-byte base64 key: %w", err)
	}
	crypto.ZeroBytes(rawKey)
	return nil
}

// Addr returns the host:port listen address string.
func (c Config) Addr() string {
	return net.JoinHostPort(c.HTTPHost, strconv.Itoa(c.HTTPPort))
}

// SlogLevel converts LogLevel into an slog.Level.
func (c Config) SlogLevel() slog.Level {
	switch strings.ToLower(c.LogLevel) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func cCheckDockerEnvConsistency(cfg Config, getenv func(string) string) error {
	if !strings.EqualFold(cfg.Env, "production") {
		return nil
	}
	if _, err := runtime.ResolveAndValidateDockerDaemonConfig(runtime.DockerDaemonSettings{
		Production: true,
		TLSVerify:  cfg.DockerTLSVerify,
		CertPath:   strings.TrimSpace(getenv("SENTRIQ_DOCKER_CERT_PATH")),
	}, getenv); err != nil {
		return err
	}
	return nil
}

func parseDurationEnv(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	return d, nil
}

func parseAllowedOrigins(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		norm, err := normalizeOrigin(trimmed)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, errors.New("SENTRIQ_ALLOWED_ORIGINS must contain at least one valid origin")
	}
	return out, nil
}

func normalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid allowed origin %q (expected http(s)://host[:port])", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("allowed origin %q must not contain path, query, or fragment", raw)
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}
