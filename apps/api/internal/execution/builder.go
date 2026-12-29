package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
)

const (
	// JobSpecSchemaVersion matches schema_version="1.0" in job-spec.v1.schema.json (immutable legacy baseline).
	JobSpecSchemaVersion = "1.0"
	// JobSpecSchemaVersionV1_1 matches schema_version="1.1" in job-spec.v1_1.schema.json (WC-01 autonomous & staged IPC).
	JobSpecSchemaVersionV1_1 = "1.1"
	// JobSpecSchemaVersionV1_2 matches schema_version="1.2" in job-spec.v1_2.schema.json (E6-T02b comprehensive discovery).
	JobSpecSchemaVersionV1_2 = "1.2"

	// DefaultHeartbeatIntervalSeconds is emitted into job-spec.v1 runtime settings.
	DefaultHeartbeatIntervalSeconds = 10

	// WorkerOutDir is the standard worker container output mount directory.
	WorkerOutDir = "/work/out"
	// WorkerControlDir is the standard read-only command mount directory for ADR-017 staged turn IPC.
	WorkerControlDir = "/work/control"
	// WorkerIPCDir is the standard observation directory inside WorkerOutDir for ADR-017 staged turn IPC.
	WorkerIPCDir = "/work/out/ipc"
	// WorkerHeartbeatPath is the standard relative heartbeat file path inside WorkerOutDir.
	WorkerHeartbeatPath = "/work/out/heartbeat.json"
	// WorkerResultPath is the standard result JSON path inside WorkerOutDir.
	WorkerResultPath = "/work/out/result.json"
)

var (
	commitSHAPattern     = regexp.MustCompile(`^[a-f0-9]{40}$`)
	containerSecretRegex = regexp.MustCompile(`^/work/secrets/[a-zA-Z0-9._-]+$`)
	containerOutRegex    = regexp.MustCompile(`^/work/out/[a-zA-Z0-9._/-]+$`)
)

// JobSpec mirrors packages/contracts/schemas/job-spec.v1.schema.json (1.0) and job-spec.v1_1.schema.json (1.1).
type JobSpec struct {
	SchemaVersion            string                       `json:"schema_version"`
	ExecutionID              string                       `json:"execution_id"`
	PlanHash                 string                       `json:"plan_hash"`
	WorkerType               string                       `json:"worker_type"`
	AttemptNumber            int                          `json:"attempt_number,omitempty"`
	WorkerID                 string                       `json:"worker_id,omitempty"`
	Module                   string                       `json:"module,omitempty"`
	HeartbeatIntervalSeconds int                          `json:"heartbeat_interval_seconds,omitempty"`
	Runtime                  *JobSpecRuntime              `json:"runtime,omitempty"`
	Target                   JobSpecTarget                `json:"target"`
	Scope                    JobSpecScope                 `json:"scope"`
	AutonomousEnvelope       *planhash.AutonomousEnvelope `json:"autonomous_envelope,omitempty"`
	DiscoveryMode            string                       `json:"discovery_mode,omitempty"`
	DiscoveryContext         *JobSpecDiscoveryContext     `json:"discovery_context,omitempty"`
	DiscoveryBudget          map[string]any               `json:"discovery_budget,omitempty"`
	TimeoutSeconds           int                          `json:"timeout_seconds"`
	Parameters               map[string]any               `json:"parameters"`
	Scenarios                []JobSpecScenario            `json:"scenarios,omitempty"`
}

// JobSpecDiscoveryContext binds a contract 1.2 comprehensive discovery job to its PostgreSQL exploration and generation.
type JobSpecDiscoveryContext struct {
	ProjectID           string `json:"project_id"`
	TargetID            string `json:"target_id"`
	ExplorationID       string `json:"exploration_id"`
	InventoryGeneration int64  `json:"inventory_generation"`
	AuthContext         string `json:"auth_context"`
}

// JobSpecRuntime specifies internal worker container communication paths.
type JobSpecRuntime struct {
	ProxyURL       string `json:"proxy_url,omitempty"`
	ProxyTokenFile string `json:"proxy_token_file,omitempty"`
	HeartbeatPath  string `json:"heartbeat_path,omitempty"`
	ResultPath     string `json:"result_path,omitempty"`
	OutputDir      string `json:"output_dir,omitempty"`
	ControlDir     string `json:"control_dir,omitempty"`
	IPCDir         string `json:"ipc_dir,omitempty"`
}

// JobSpecTarget represents approved target configuration in job-spec.v1.
type JobSpecTarget struct {
	URL                 string               `json:"url"`
	CommitSHA           string               `json:"commit_sha,omitempty"`
	IsPrivateLab        bool                 `json:"is_private_lab"`
	PrivateLabEndpoints []JobSpecLabEndpoint `json:"private_lab_endpoints"`
	AuthSecretFile      string               `json:"auth_secret_file,omitempty"`
}

// JobSpecLabEndpoint represents one pinned private lab endpoint.
type JobSpecLabEndpoint struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// JobSpecScope mirrors approved scope limits in job-spec.v1.
type JobSpecScope struct {
	AllowedHosts      []string           `json:"allowed_hosts"`
	IncludePaths      []string           `json:"include_paths"`
	ExcludePaths      []string           `json:"exclude_paths"`
	AllowedMethods    []string           `json:"allowed_methods"`
	AllowActiveScan   bool               `json:"allow_active_scan"`
	MaxRequestsPerSec int                `json:"max_requests_per_sec,omitempty"`
	MaxCrawlDepth     int                `json:"max_crawl_depth,omitempty"`
	RepoLimits        *JobSpecRepoLimits `json:"repo_limits,omitempty"`
}

// JobSpecRepoLimits carries approved repository extraction/size limits for source_audit.
type JobSpecRepoLimits struct {
	MaxArchiveMB    int      `json:"max_archive_mb"`
	MaxExtractedMB  int      `json:"max_extracted_mb"`
	MaxFileCount    int      `json:"max_file_count"`
	MaxSingleFileKB int      `json:"max_single_file_kb"`
	ExcludeGlobs    []string `json:"exclude_globs"`
}

// JobSpecScenario maps one frozen approved test case into job-spec.v1.scenarios[].
type JobSpecScenario struct {
	TestCaseID     string         `json:"test_case_id,omitempty"`
	Code           string         `json:"code"`
	Title          string         `json:"title"`
	Objective      string         `json:"objective,omitempty"`
	Preconditions  string         `json:"preconditions,omitempty"`
	ExpectedResult string         `json:"expected_result,omitempty"`
	Assertions     []any          `json:"assertions,omitempty"`
	Classification string         `json:"classification,omitempty"`
	TestData       map[string]any `json:"test_data,omitempty"`
	Category       string         `json:"category"`
	Steps          []JobSpecStep  `json:"steps"`
}

// JobSpecStep defines one deterministic scenario step referencing secrets only symbolically.
type JobSpecStep struct {
	StepIndex int    `json:"step_index,omitempty"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Value     any    `json:"value,omitempty"`
	ValueRef  string `json:"value_ref,omitempty"`
	Expected  string `json:"expected"`
}

// VerifiedExecutionContext holds immutable, Dual Gate #2-verified snapshot artifacts.
type VerifiedExecutionContext struct {
	Job                   Job
	Approval              ApprovalDispatchRecord
	Snapshot              planhash.PlanSnapshot
	Envelope              *planhash.AutonomousEnvelope
	FrozenCases           []FrozenTestCase
	SecretRefs            []SecretRef
	TargetAccount         *string
	RegistrationDiscovery *AutoRegistrationDiscovery
}

// IsAutoRegistration reports whether this context executes an approved automation/auto_registration job.
func (v VerifiedExecutionContext) IsAutoRegistration() bool {
	return v.Job.Module == ModuleAutomation && v.Snapshot.Plan.ScanMode == plan.ScanModeAutoRegistration
}

// JobSpecBuildOptions configures runtime transport/secret mount paths for BuildJobSpec.
type JobSpecBuildOptions struct {
	ProxyURL                 string
	ProxyTokenFile           string
	AuthSecretFile           string
	HeartbeatIntervalSeconds int
	RegistrationDiscovery    *AutoRegistrationDiscovery
	EnableTurnIPC            bool
	DiscoveryMode            string
	DiscoveryContext         *JobSpecDiscoveryContext
	DiscoveryBudget          map[string]any
}

// VerifyDualGate validates an execution job against its bound approval snapshot, RFC 8785
// plan_hash, frozen_test_cases digest, retry state, and target/scope security rules.
// It NEVER reads mutable targets, target_scopes, or test_cases tables.
func VerifyDualGate(
	job Job,
	app ApprovalDispatchRecord,
	parent *ParentRetryState,
	now time.Time,
) (VerifiedExecutionContext, string, error) {
	refNow := now.UTC()

	if !planhash.EqualHash(app.ID, job.ApprovalID) && app.ID != job.ApprovalID {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: approval_id mismatch", ErrDualGateRejected)
	}
	if app.ProjectID != job.ProjectID || app.TestPlanID != job.TestPlanID {
		return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: project/plan binding mismatch", ErrDualGateRejected)
	}
	if app.Status != "Approved" {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: approval status is %q, require Approved", ErrDualGateRejected, app.Status)
	}
	if app.ExpiresAt == nil || !app.ExpiresAt.After(refNow) {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: %w", ErrDualGateRejected, ErrApprovalExpired)
	}
	if app.MaxExecutions != 1 || app.ExecutionsUsed != 1 {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: invalid approval quota state (%d/%d)", ErrDualGateRejected, app.ExecutionsUsed, app.MaxExecutions)
	}

	if job.AttemptNumber == 2 {
		if job.ParentExecutionID == nil || parent == nil {
			return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: attempt 2 missing parent execution state", ErrDualGateRejected)
		}
		if parent.ID != *job.ParentExecutionID || parent.ApprovalID != job.ApprovalID || parent.AttemptNumber != 1 {
			return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: retry parent mismatch", ErrDualGateRejected)
		}
		if parent.Status != StatusFailed || parent.TargetContacted {
			return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: zero-contact retry policy violated (status=%s target_contacted=%v)", ErrDualGateRejected, parent.Status, parent.TargetContacted)
		}
	}

	if !planhash.EqualHash(app.PlanHash, job.VerifiedPlanHash) {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: verified_plan_hash differs from approved plan_hash", ErrDualGateRejected)
	}

	// Recompute RFC 8785 hash from immutable approvals.plan_snapshot.
	computedSnapHash, err := planhash.HashJSON(app.PlanSnapshot)
	if err != nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: canonicalize plan_snapshot: %v", ErrDualGateRejected, err)
	}
	if !planhash.EqualHash(computedSnapHash, app.PlanHash) {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: plan_snapshot digest mismatch against approval plan_hash", ErrDualGateRejected)
	}

	var snap planhash.PlanSnapshot
	if err := json.Unmarshal(app.PlanSnapshot, &snap); err != nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: decode plan_snapshot: %v", ErrDualGateRejected, err)
	}
	var verifiedEnvelope *planhash.AutonomousEnvelope
	switch snap.SchemaVersion {
	case planhash.SchemaVersionStatic:
		if snap.Plan.AutonomousEnvelope != nil {
			return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: schema_version %q cannot contain autonomous_envelope", ErrDualGateRejected, snap.SchemaVersion)
		}
	case planhash.SchemaVersionAutonomous:
		if snap.Plan.AutonomousEnvelope == nil {
			return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: schema_version %q missing autonomous_envelope", ErrDualGateRejected, snap.SchemaVersion)
		}
		normEnv, envErr := planhash.NormalizeAndValidateEnvelope(*snap.Plan.AutonomousEnvelope)
		if envErr != nil {
			return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: %v", ErrDualGateRejected, envErr)
		}
		if err := planhash.ValidateEnvelopeWithinScope(normEnv, snap.Scope); err != nil {
			return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: %w", ErrDualGateRejected, err)
		}
		switch snap.Plan.Module {
		case ModuleExploration:
			if normEnv.Mode != planhash.EnvelopeModeDiscovery {
				return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: exploration job cannot run envelope mode %q", ErrDualGateRejected, normEnv.Mode)
			}
		case ModuleAutomation:
			if normEnv.Mode != planhash.EnvelopeModeTesting && normEnv.Mode != planhash.EnvelopeModeHybrid {
				return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: automation job cannot run envelope mode %q", ErrDualGateRejected, normEnv.Mode)
			}
		default:
			return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: module %q does not allow autonomous_envelope", ErrDualGateRejected, snap.Plan.Module)
		}
		verifiedEnvelope = &normEnv
	default:
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: unsupported snapshot schema_version %q", ErrDualGateRejected, snap.SchemaVersion)
	}
	if snap.ProjectID != job.ProjectID || snap.Plan.ID != job.TestPlanID {
		return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: snapshot project/plan mismatch", ErrDualGateRejected)
	}
	if snap.Plan.Module != job.Module || !ValidateModuleWorkerPair(snap.Plan.Module, job.WorkerType) {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: snapshot module/worker mismatch", ErrDualGateRejected)
	}
	if !plan.IsValidScanMode(snap.Plan.Module, snap.Plan.ScanMode) {
		return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: unsupported scan_mode %q for module %q", ErrDualGateRejected, snap.Plan.ScanMode, snap.Plan.Module)
	}

	if err := validateSnapshotTargetAndScope(snap); err != nil {
		return VerifiedExecutionContext{}, FailureScopeViolation, err
	}

	frozenCases, err := ValidateFrozenTestCases(job.FrozenTestCases)
	if err != nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: %w", ErrDualGateRejected, err)
	}
	frozenDigest, err := planhash.ComputeTestCasesDigest(frozenCases)
	if err != nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: compute frozen test_cases_digest: %v", ErrDualGateRejected, err)
	}
	if !planhash.EqualHash(frozenDigest, snap.Plan.TestCasesDigest) {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: frozen_test_cases digest mismatch against approved snapshot", ErrDualGateRejected)
	}

	if job.Module == ModuleAutomation {
		switch snap.Plan.ScanMode {
		case plan.ScanModeFunctional:
			if verifiedEnvelope == nil && len(frozenCases) == 0 {
				return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: automation functional job requires at least 1 frozen approved test case", ErrDualGateRejected)
			}
			for i, tc := range frozenCases {
				if tc.ReviewStatus != "approved" || !tc.IsEnabled {
					return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: frozen test_cases[%d] must be approved and enabled", ErrDualGateRejected, i)
				}
				if tc.TargetID != snap.Target.ID {
					return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: frozen test_cases[%d] target_id mismatch", ErrDualGateRejected, i)
				}
			}
		case plan.ScanModeAutoRegistration:
			if !snap.Scope.AllowAutoRegister {
				return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: %w: auto_registration job requires target_scopes.allow_auto_register=true", ErrDualGateRejected, ErrScopeViolation)
			}
			if !scopeAllowsMethod(snap.Scope.AllowedMethods, "POST") {
				return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: %w: auto_registration job requires HTTP POST in target_scopes.allowed_methods", ErrDualGateRejected, ErrScopeViolation)
			}
		}
	}

	refs, acctID, err := collectValidatedSecretRefs(snap, frozenCases)
	if err != nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: %w", ErrDualGateRejected, err)
	}
	if verifiedEnvelope != nil && acctID != nil {
		allowedAcct := false
		for _, id := range verifiedEnvelope.AuthorizedAccountIDs {
			if id == *acctID {
				allowedAcct = true
				break
			}
		}
		if !allowedAcct {
			return VerifiedExecutionContext{}, FailureScopeViolation, fmt.Errorf("%w: %w: target_account_id %s is not in autonomous_envelope.authorized_account_ids", ErrDualGateRejected, planhash.ErrEnvelopeExpansionRequiresApproval, *acctID)
		}
	}

	return VerifiedExecutionContext{
		Job:           job,
		Approval:      app,
		Snapshot:      snap,
		Envelope:      verifiedEnvelope,
		FrozenCases:   frozenCases,
		SecretRefs:    refs,
		TargetAccount: acctID,
	}, "", nil
}

// VerifyDualGateTx locks the approval (and parent execution if retry) inside tx and runs VerifyDualGate.
func VerifyDualGateTx(
	ctx context.Context,
	tx *sql.Tx,
	repo *Repository,
	job Job,
	now time.Time,
) (VerifiedExecutionContext, string, error) {
	if tx == nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, ErrNilTx
	}
	if repo == nil {
		return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: nil repository", ErrValidation)
	}

	app, err := repo.LockApprovalForDispatchTx(ctx, tx, job.ApprovalID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: approval not found", ErrDualGateRejected)
		}
		return VerifiedExecutionContext{}, FailureInfraStartup, err
	}

	var parent *ParentRetryState
	if job.AttemptNumber == 2 && job.ParentExecutionID != nil {
		pState, pErr := repo.LoadParentRetryStateTx(ctx, tx, *job.ParentExecutionID)
		if pErr != nil {
			if errors.Is(pErr, ErrNotFound) {
				return VerifiedExecutionContext{}, FailureInfraStartup, fmt.Errorf("%w: parent execution not found", ErrDualGateRejected)
			}
			return VerifiedExecutionContext{}, FailureInfraStartup, pErr
		}
		parent = &pState
	}

	return VerifyDualGate(job, app, parent, now)
}

// BuildJobSpec builds a job-spec.v1-compatible payload strictly from VerifiedExecutionContext
// (approved snapshot + frozen_test_cases), never querying mutable tables or embedding secrets.
func BuildJobSpec(verified VerifiedExecutionContext, opts JobSpecBuildOptions) (JobSpec, error) {
	snap := verified.Snapshot
	job := verified.Job

	if job.TimeoutSeconds < MinTimeoutSeconds || job.TimeoutSeconds > MaxTimeoutSeconds {
		return JobSpec{}, fmt.Errorf("%w: timeout_seconds out of bounds (%d)", ErrValidation, job.TimeoutSeconds)
	}
	if job.Module == ModuleSecurity || snap.Plan.Module == ModuleSecurity {
		if parsedURL, pErr := url.Parse(snap.Target.CanonicalURL); pErr == nil && parsedURL.Host != "" {
			if bad, reason := secassessment.IsForbiddenInternalOrDBHostPort(parsedURL.Host); bad {
				return JobSpec{}, fmt.Errorf("%w: security target host %q forbidden (%s)", ErrScopeViolation, parsedURL.Host, reason)
			}
		}
		for _, allowedHost := range snap.Scope.AllowedHosts {
			if bad, reason := secassessment.IsForbiddenInternalOrDBHostPort(allowedHost); bad {
				return JobSpec{}, fmt.Errorf("%w: security allowed_hosts entry %q forbidden (%s)", ErrScopeViolation, allowedHost, reason)
			}
		}
	}

	if opts.AuthSecretFile != "" && !containerSecretRegex.MatchString(opts.AuthSecretFile) {
		return JobSpec{}, fmt.Errorf("%w: invalid auth_secret_file mount path", ErrInvalidSecretRef)
	}
	if opts.ProxyTokenFile != "" && !containerSecretRegex.MatchString(opts.ProxyTokenFile) {
		return JobSpec{}, fmt.Errorf("%w: invalid proxy_token_file mount path", ErrInvalidSecretRef)
	}

	hbInterval := opts.HeartbeatIntervalSeconds
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatIntervalSeconds
	}
	if hbInterval > 300 {
		hbInterval = 300
	}

	endpoints := make([]JobSpecLabEndpoint, 0, len(snap.Target.PrivateLabEndpoints))
	for _, ep := range snap.Target.PrivateLabEndpoints {
		endpoints = append(endpoints, JobSpecLabEndpoint{
			Host: ep.Host,
			IP:   ep.IP,
			Port: ep.Port,
		})
	}

	targetSpec := JobSpecTarget{
		URL:                 snap.Target.CanonicalURL,
		IsPrivateLab:        snap.Target.IsPrivateLab,
		PrivateLabEndpoints: endpoints,
		AuthSecretFile:      opts.AuthSecretFile,
	}
	if snap.Target.TargetType == "github_repo" {
		if shaVal, ok := snap.Plan.Parameters["commit_sha"].(string); ok {
			shaTrim := strings.ToLower(strings.TrimSpace(shaVal))
			if shaTrim != "" {
				if !commitSHAPattern.MatchString(shaTrim) {
					return JobSpec{}, fmt.Errorf("%w: invalid commit_sha parameter", ErrValidation)
				}
				targetSpec.CommitSHA = shaTrim
			}
		}
	}

	scopeSpec := JobSpecScope{
		AllowedHosts:    append([]string(nil), snap.Scope.AllowedHosts...),
		IncludePaths:    append([]string(nil), snap.Scope.IncludePaths...),
		ExcludePaths:    append([]string(nil), snap.Scope.ExcludePaths...),
		AllowedMethods:  append([]string(nil), snap.Scope.AllowedMethods...),
		AllowActiveScan: snap.Scope.AllowActiveScan,
	}
	if snap.Scope.MaxRequestsPerSec >= 1 && snap.Scope.MaxRequestsPerSec <= 100 {
		scopeSpec.MaxRequestsPerSec = snap.Scope.MaxRequestsPerSec
	}
	if snap.Scope.MaxCrawlDepth >= 1 && snap.Scope.MaxCrawlDepth <= 10 {
		scopeSpec.MaxCrawlDepth = snap.Scope.MaxCrawlDepth
	}
	if job.Module == ModuleSourceAudit || snap.Target.TargetType == "github_repo" {
		globs := make([]string, len(snap.Scope.RepoExcludeGlobs))
		copy(globs, snap.Scope.RepoExcludeGlobs)
		scopeSpec.RepoLimits = &JobSpecRepoLimits{
			MaxArchiveMB:    snap.Scope.RepoMaxSizeMB,
			MaxExtractedMB:  snap.Scope.RepoMaxExtractedMB,
			MaxFileCount:    snap.Scope.RepoMaxFileCount,
			MaxSingleFileKB: snap.Scope.RepoMaxSingleFileKB,
			ExcludeGlobs:    globs,
		}
	}

	paramsCopy := cloneMapWithoutSecrets(snap.Plan.Parameters)
	if paramsCopy == nil {
		paramsCopy = map[string]any{}
	}
	scanMode := strings.TrimSpace(snap.Plan.ScanMode)
	if scanMode == "" {
		return JobSpec{}, fmt.Errorf("%w: frozen plan snapshot scan_mode is required", ErrValidation)
	}
	if !plan.IsValidScanMode(snap.Plan.Module, scanMode) {
		return JobSpec{}, fmt.Errorf("%w: unsupported scan_mode %q for module %q", ErrScopeViolation, scanMode, snap.Plan.Module)
	}
	// Authoritatively inject scan_mode from the frozen execution plan snapshot, overriding any stale/untrusted value.
	paramsCopy["scan_mode"] = scanMode
	if job.Module == ModuleAutomation && scanMode == plan.ScanModeAutoRegistration {
		paramsCopy["allow_auto_register"] = snap.Scope.AllowAutoRegister
		consentPol := strings.TrimSpace(snap.Scope.ConsentPolicy)
		if consentPol == "" {
			consentPol = "reject_all"
		}
		paramsCopy["consent_policy"] = consentPol
		regDisc := verified.RegistrationDiscovery
		if regDisc == nil {
			regDisc = opts.RegistrationDiscovery
		}
		if regDisc != nil {
			paramsCopy["registration_discovery"] = regDisc
		}
	}

	scenarios, err := buildScenariosFromFrozenCases(verified.FrozenCases)
	if err != nil {
		return JobSpec{}, err
	}

	discoveryMode := strings.TrimSpace(opts.DiscoveryMode)
	if discoveryMode != "" && discoveryMode != "passive_bfs" && discoveryMode != "comprehensive_dom_ax" {
		return JobSpec{}, fmt.Errorf("%w: invalid discovery_mode %q", ErrValidation, discoveryMode)
	}

	hasEdgeCase := false
	for _, sc := range scenarios {
		if strings.EqualFold(strings.TrimSpace(sc.Classification), "edge case") {
			hasEdgeCase = true
			break
		}
	}

	useV12 := opts.DiscoveryContext != nil
	useV11 := !useV12 && (verified.Envelope != nil || opts.EnableTurnIPC || discoveryMode == "comprehensive_dom_ax" || hasEdgeCase)
	schemaVer := JobSpecSchemaVersion
	var specEnvelope *planhash.AutonomousEnvelope
	var specDiscoveryCtx *JobSpecDiscoveryContext
	var specDiscoveryBudget map[string]any
	if useV12 {
		if job.Module != ModuleExploration || scanMode != "exploration" {
			return JobSpec{}, fmt.Errorf("%w: contract 1.2 requires module=exploration and scan_mode=exploration", ErrScopeViolation)
		}
		if scopeSpec.AllowActiveScan {
			return JobSpec{}, fmt.Errorf("%w: contract 1.2 forbids allow_active_scan=true", ErrScopeViolation)
		}
		for _, m := range scopeSpec.AllowedMethods {
			up := strings.ToUpper(strings.TrimSpace(m))
			if up != "GET" && up != "HEAD" && up != "OPTIONS" {
				return JobSpec{}, fmt.Errorf("%w: contract 1.2 forbids non-read-only method %q", ErrScopeViolation, up)
			}
		}
		if opts.DiscoveryContext.InventoryGeneration < 1 || strings.TrimSpace(opts.DiscoveryContext.AuthContext) == "" {
			return JobSpec{}, fmt.Errorf("%w: invalid discovery_context for contract 1.2", ErrValidation)
		}
		schemaVer = JobSpecSchemaVersionV1_2
		discoveryMode = "comprehensive_dom_ax"
		clonedCtx := *opts.DiscoveryContext
		specDiscoveryCtx = &clonedCtx
		if len(opts.DiscoveryBudget) > 0 {
			specDiscoveryBudget = make(map[string]any, len(opts.DiscoveryBudget))
			for k, v := range opts.DiscoveryBudget {
				specDiscoveryBudget[k] = v
			}
		}
		scenarios = nil
		if verified.Envelope != nil {
			cloned := cloneAutonomousEnvelope(*verified.Envelope)
			specEnvelope = &cloned
			delete(paramsCopy, "autonomous_envelope")
		}
	} else if useV11 {
		schemaVer = JobSpecSchemaVersionV1_1
		if verified.Envelope != nil {
			cloned := cloneAutonomousEnvelope(*verified.Envelope)
			specEnvelope = &cloned
			delete(paramsCopy, "autonomous_envelope")
		}
	}

	var workerID string
	if job.WorkerID != nil {
		workerID = *job.WorkerID
	}

	var runtimeSpec *JobSpecRuntime
	if opts.ProxyURL != "" || opts.ProxyTokenFile != "" || useV11 {
		runtimeSpec = &JobSpecRuntime{
			ProxyURL:       opts.ProxyURL,
			ProxyTokenFile: opts.ProxyTokenFile,
			HeartbeatPath:  WorkerHeartbeatPath,
			ResultPath:     WorkerResultPath,
			OutputDir:      WorkerOutDir,
		}
		if useV11 {
			runtimeSpec.ControlDir = WorkerControlDir
			runtimeSpec.IPCDir = WorkerIPCDir
		}
		if !containerOutRegex.MatchString(runtimeSpec.HeartbeatPath) || !containerOutRegex.MatchString(runtimeSpec.ResultPath) {
			return JobSpec{}, fmt.Errorf("%w: invalid runtime path", ErrValidation)
		}
	}

	return JobSpec{
		SchemaVersion:            schemaVer,
		ExecutionID:              job.ID,
		PlanHash:                 job.VerifiedPlanHash,
		WorkerType:               job.WorkerType,
		AttemptNumber:            job.AttemptNumber,
		WorkerID:                 workerID,
		Module:                   job.Module,
		HeartbeatIntervalSeconds: hbInterval,
		Runtime:                  runtimeSpec,
		Target:                   targetSpec,
		Scope:                    scopeSpec,
		AutonomousEnvelope:       specEnvelope,
		DiscoveryMode:            discoveryMode,
		DiscoveryContext:         specDiscoveryCtx,
		DiscoveryBudget:          specDiscoveryBudget,
		TimeoutSeconds:           job.TimeoutSeconds,
		Parameters:               paramsCopy,
		Scenarios:                scenarios,
	}, nil
}

func validateSnapshotTargetAndScope(snap planhash.PlanSnapshot) error {
	if snap.Target.AuthorizationStatus != "declared_authorized" {
		return fmt.Errorf("%w: target authorization_status=%q is not authorized", ErrScopeViolation, snap.Target.AuthorizationStatus)
	}
	parsedURL, err := url.Parse(snap.Target.CanonicalURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return fmt.Errorf("%w: invalid snapshot target canonical_url", ErrScopeViolation)
	}
	if len(snap.Scope.AllowedHosts) == 0 {
		return fmt.Errorf("%w: scope allowed_hosts must not be empty", ErrScopeViolation)
	}
	if snap.Target.IsPrivateLab && len(snap.Target.PrivateLabEndpoints) == 0 {
		return fmt.Errorf("%w: private lab target missing private_lab_endpoints", ErrScopeViolation)
	}
	if !hostAllowedByScope(parsedURL, snap.Scope.AllowedHosts) {
		return fmt.Errorf("%w: target host %q outside approved scope.allowed_hosts", ErrScopeViolation, parsedURL.Host)
	}
	if snap.Target.TargetType == "github_repo" && strings.ToLower(parsedURL.Hostname()) != "github.com" {
		return fmt.Errorf("%w: github_repo target must use github.com", ErrScopeViolation)
	}
	if snap.Plan.Module == ModuleSecurity {
		if bad, reason := secassessment.IsForbiddenInternalOrDBHostPort(parsedURL.Host); bad {
			return fmt.Errorf("%w: security target host %q forbidden (%s)", ErrScopeViolation, parsedURL.Host, reason)
		}
		for _, allowedHost := range snap.Scope.AllowedHosts {
			if bad, reason := secassessment.IsForbiddenInternalOrDBHostPort(allowedHost); bad {
				return fmt.Errorf("%w: security allowed_hosts entry %q forbidden (%s)", ErrScopeViolation, allowedHost, reason)
			}
		}
		if snap.Plan.ScanMode == "active" && !snap.Scope.AllowActiveScan {
			return fmt.Errorf("%w: active scan requires scope.allow_active_scan=true", ErrScopeViolation)
		}
	}
	if len(snap.Scope.IncludePaths) == 0 || len(snap.Scope.AllowedMethods) == 0 {
		return fmt.Errorf("%w: scope include_paths and allowed_methods must not be empty", ErrScopeViolation)
	}
	return nil
}

func scopeAllowsMethod(methods []string, want string) bool {
	targetUpper := strings.ToUpper(strings.TrimSpace(want))
	for _, m := range methods {
		if strings.ToUpper(strings.TrimSpace(m)) == targetUpper {
			return true
		}
	}
	return false
}

func hostAllowedByScope(u *url.URL, allowedHosts []string) bool {
	fullHost := strings.ToLower(strings.TrimSpace(u.Host))
	hostname := strings.ToLower(strings.TrimSpace(u.Hostname()))
	for _, entry := range allowedHosts {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if e == fullHost || (u.Port() == "" && e == hostname) {
			return true
		}
		if strings.HasPrefix(e, "*.") {
			suffix := e[1:] // ".example.test"
			if strings.HasSuffix(hostname, suffix) && len(hostname) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func collectValidatedSecretRefs(snap planhash.PlanSnapshot, cases []FrozenTestCase) ([]SecretRef, *string, error) {
	var acctID *string
	if rawAcct, ok := snap.Plan.Parameters["target_account_id"]; ok && rawAcct != nil {
		acctStr, isStr := rawAcct.(string)
		if !isStr {
			return nil, nil, fmt.Errorf("%w: target_account_id must be a UUID string", ErrInvalidSecretRef)
		}
		normAcct, valid := project.NormalizeUUID(acctStr)
		if !valid {
			return nil, nil, fmt.Errorf("%w: invalid target_account_id UUID", ErrInvalidSecretRef)
		}
		acctID = &normAcct
	}

	seen := make(map[string]struct{})
	var refs []SecretRef
	addRef := func(ref SecretRef) {
		key := ref.Canonical()
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			refs = append(refs, ref)
		}
	}

	if snap.Target.HasAuthConfig {
		ref, err := ParseSecretRef("target.auth", snap.Target.ID, acctID)
		if err != nil {
			return nil, nil, err
		}
		addRef(ref)
	}

	// E6-T02c: stage target_account credentials via Vault for opt-in authenticated discovery plans (no scenarios).
	if acctID != nil && snap.Plan.Module == ModuleExploration {
		if rawAuth, ok := snap.Plan.Parameters["auth_discovery"].(map[string]any); ok {
			if enabled, _ := rawAuth["enabled"].(bool); enabled {
				ref, err := ParseSecretRef("account:"+*acctID+".all", snap.Target.ID, acctID)
				if err != nil {
					return nil, nil, err
				}
				addRef(ref)
			}
		}
	}

	for _, tc := range cases {
		for _, stepRaw := range tc.Steps {
			stepObj, ok := stepRaw.(map[string]any)
			if !ok {
				continue
			}
			valRefRaw, hasRef := stepObj["value_ref"]
			if !hasRef || valRefRaw == nil {
				continue
			}
			valRefStr, ok := valRefRaw.(string)
			if !ok {
				return nil, nil, fmt.Errorf("%w: step value_ref must be a string", ErrInvalidSecretRef)
			}
			trimmedRef := strings.TrimSpace(valRefStr)
			if trimmedRef == "" {
				continue
			}
			// Symbolic non-secret test_data.<key> references resolve from frozen scenario test_data, not Vault secrets.
			if strings.HasPrefix(trimmedRef, "test_data.") {
				if strings.Contains(trimmedRef, "..") || len(trimmedRef) > 160 || !symbolicRefPattern.MatchString(trimmedRef) {
					return nil, nil, fmt.Errorf("%w: invalid test_data reference syntax", ErrInvalidSecretRef)
				}
				continue
			}
			ref, err := ParseSecretRef(trimmedRef, snap.Target.ID, acctID)
			if err != nil {
				return nil, nil, err
			}
			addRef(ref)
		}
	}

	return refs, acctID, nil
}

func buildScenariosFromFrozenCases(cases []FrozenTestCase) ([]JobSpecScenario, error) {
	if len(cases) == 0 {
		return nil, nil
	}
	out := make([]JobSpecScenario, 0, len(cases))
	for i, tc := range cases {
		if len(tc.Steps) == 0 {
			return nil, fmt.Errorf("%w: frozen test case[%d] missing steps", ErrFrozenPayloadInvalid, i)
		}
		steps := make([]JobSpecStep, 0, len(tc.Steps))
		for sIdx, rawStep := range tc.Steps {
			m, ok := rawStep.(map[string]any)
			if !ok || m == nil {
				return nil, fmt.Errorf("%w: frozen test case[%d].steps[%d] must be an object", ErrFrozenPayloadInvalid, i, sIdx)
			}
			action, _ := m["action"].(string)
			tgt, _ := m["target"].(string)
			if strings.TrimSpace(tgt) == "" {
				tgt, _ = m["target_locator"].(string)
			}
			expected, _ := m["expected"].(string)
			if strings.TrimSpace(expected) == "" {
				expected = tc.ExpectedResult
			}
			if strings.TrimSpace(action) == "" || strings.TrimSpace(expected) == "" {
				return nil, fmt.Errorf("%w: frozen test case[%d].steps[%d] requires action and expected", ErrFrozenPayloadInvalid, i, sIdx)
			}
			valRef, _ := m["value_ref"].(string)
			var scalarVal any
			if rawVal, hasVal := m["value"]; hasVal && rawVal != nil {
				switch typedVal := rawVal.(type) {
				case string, float64, int, int64, bool:
					scalarVal = typedVal
				default:
					return nil, fmt.Errorf("%w: frozen test case[%d].steps[%d].value must be a scalar string/number/boolean", ErrFrozenPayloadInvalid, i, sIdx)
				}
			}
			stepNum := sIdx + 1
			if rawNum, hasNum := m["step_index"]; hasNum {
				if f, ok := rawNum.(float64); ok && int(f) >= 1 {
					stepNum = int(f)
				}
			}
			steps = append(steps, JobSpecStep{
				StepIndex: stepNum,
				Action:    strings.TrimSpace(action),
				Target:    tgt,
				Value:     scalarVal,
				ValueRef:  strings.TrimSpace(valRef),
				Expected:  strings.TrimSpace(expected),
			})
		}

		code := strings.TrimSpace(tc.TestCaseCode)
		if code == "" {
			code = fmt.Sprintf("TC-%03d", i+1)
		}
		assertions := make([]any, 0, len(tc.Assertions))
		assertions = append(assertions, tc.Assertions...)

		var testData map[string]any
		if len(tc.TestData) > 0 {
			testData = cloneMapWithoutSecrets(tc.TestData)
		}

		out = append(out, JobSpecScenario{
			TestCaseID:     tc.ID,
			Code:           code,
			Title:          tc.Title,
			Objective:      tc.Objective,
			Preconditions:  tc.Preconditions,
			ExpectedResult: tc.ExpectedResult,
			Assertions:     assertions,
			Classification: strings.TrimSpace(tc.Classification),
			TestData:       testData,
			Category:       mapCaseCategory(tc),
			Steps:          steps,
		})
	}
	return out, nil
}

func mapCaseCategory(tc FrozenTestCase) string {
	switch strings.ToLower(strings.TrimSpace(tc.Classification)) {
	case "negative", "boundary", "edge case":
		return "validation"
	case "security", "security_check":
		return "security_check"
	default:
		return "ui"
	}
}

func cloneAutonomousEnvelope(in planhash.AutonomousEnvelope) planhash.AutonomousEnvelope {
	return planhash.AutonomousEnvelope{
		Mode:                 in.Mode,
		AllowedHosts:         append([]string{}, in.AllowedHosts...),
		IncludePaths:         append([]string{}, in.IncludePaths...),
		ExcludePaths:         append([]string{}, in.ExcludePaths...),
		AllowedMethods:       append([]string{}, in.AllowedMethods...),
		MutationPolicy:       in.MutationPolicy,
		MaxPages:             in.MaxPages,
		MaxReasoningSteps:    in.MaxReasoningSteps,
		MaxReplans:           in.MaxReplans,
		RepeatStateLimit:     in.RepeatStateLimit,
		AuthorizedAccountIDs: append([]string{}, in.AuthorizedAccountIDs...),
	}
}

func cloneMapWithoutSecrets(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}
