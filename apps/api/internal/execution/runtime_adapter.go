package execution

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

// WorkerRepoDir is the read-only mounted repository directory inside source_audit containers.
const WorkerRepoDir = "/work/repo"

// isOfflineWorkerType identifies workers that MUST run with runtime.NetworkNone,
// zero egress-proxy wiring, and zero proxy.token materialization.
func isOfflineWorkerType(workerType string) bool {
	switch strings.TrimSpace(workerType) {
	case "pdf_renderer", WorkerSourceAudit:
		return true
	default:
		return false
	}
}

// RuntimeSpecOptions configures how an execution DispatchInput is translated into a
// hardened runtime.ContainerSpec without exposing Docker SDK types to the execution domain.
type RuntimeSpecOptions struct {
	ImageRef               string
	AllowedInternalNetwork string
	ProxyURL               string
	ProxyIP                string
	ProxyHostAlias         string
	WorkerUser             string
	DBScope                string
	InstanceID             string
	SpecFilePath           string
	ControlDirHostPath     string
	RepoDirHostPath        string
	OutputDirHostPath      string
	Command                []string
	Env                    map[string]string
}

// BuildRuntimeContainerSpec builds a fail-closed runtime.ContainerSpec from an approved
// DispatchInput and materialized read-only secrets directory.
func BuildRuntimeContainerSpec(in DispatchInput, opts RuntimeSpecOptions) (runtime.ContainerSpec, error) {
	execID, ok := project.NormalizeUUID(in.Job.ID)
	if !ok {
		return runtime.ContainerSpec{}, fmt.Errorf("%w: invalid execution job ID", ErrValidation)
	}
	if strings.TrimSpace(in.Spec.ExecutionID) != "" && in.Spec.ExecutionID != execID {
		return runtime.ContainerSpec{}, fmt.Errorf("%w: job spec execution_id mismatch", ErrValidation)
	}

	workerID := ""
	if in.Job.WorkerID != nil {
		workerID = strings.TrimSpace(*in.Job.WorkerID)
	}
	if workerID == "" {
		workerID = strings.TrimSpace(in.Spec.WorkerID)
	}
	if _, err := NormalizeWorkerID(workerID); err != nil {
		return runtime.ContainerSpec{}, err
	}

	preset, err := runtime.PresetResourcePolicy(in.Job.WorkerType)
	if err != nil {
		return runtime.ContainerSpec{}, err
	}
	timeoutSec := in.Job.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = in.Spec.TimeoutSeconds
	}
	if timeoutSec > 0 {
		preset.ExecutionTimeout = time.Duration(timeoutSec) * time.Second
	}

	netMode := strings.TrimSpace(opts.AllowedInternalNetwork)
	if netMode == "" {
		netMode = runtime.DefaultWorkerInternalNetwork
	}
	if isOfflineWorkerType(in.Job.WorkerType) {
		netMode = runtime.NetworkNone
	}

	secCfg := runtime.DefaultSecurityConfig(netMode)
	if strings.TrimSpace(opts.WorkerUser) != "" {
		secCfg.User = strings.TrimSpace(opts.WorkerUser)
	}
	if netMode != runtime.NetworkNone && strings.TrimSpace(opts.ProxyIP) != "" {
		alias := strings.TrimSpace(opts.ProxyHostAlias)
		if alias == "" {
			alias = "sentriq-egress-proxy"
		}
		secCfg.ExtraHosts = append(secCfg.ExtraHosts, alias+":"+strings.TrimSpace(opts.ProxyIP))
	}

	envMap := make(map[string]string, len(opts.Env)+3)
	for k, v := range opts.Env {
		envMap[k] = v
	}
	if netMode != runtime.NetworkNone && strings.TrimSpace(opts.ProxyURL) != "" {
		proxyURL := strings.TrimSpace(opts.ProxyURL)
		envMap["HTTP_PROXY"] = proxyURL
		envMap["HTTPS_PROXY"] = proxyURL
		envMap["NO_PROXY"] = "localhost,127.0.0.1"
	}

	var mounts []runtime.BindMount
	if strings.TrimSpace(opts.SpecFilePath) != "" {
		mounts = append(mounts, runtime.BindMount{
			Source:   opts.SpecFilePath,
			Target:   "/work/spec.json",
			ReadOnly: true,
		})
	}
	if in.Job.WorkerType != WorkerSourceAudit && in.MaterializedSecrets != nil && strings.TrimSpace(in.MaterializedSecrets.Mount.HostDir) != "" {
		mounts = append(mounts, runtime.BindMount{
			Source:   in.MaterializedSecrets.Mount.HostDir,
			Target:   ContainerSecretsDir,
			ReadOnly: true,
		})
	}
	if in.Job.WorkerType == WorkerSourceAudit {
		if strings.TrimSpace(opts.RepoDirHostPath) == "" {
			return runtime.ContainerSpec{}, fmt.Errorf("%w: source_audit worker requires read-only RepoDirHostPath mount", ErrValidation)
		}
		mounts = append(mounts, runtime.BindMount{
			Source:   opts.RepoDirHostPath,
			Target:   WorkerRepoDir,
			ReadOnly: true,
		})
	} else if strings.TrimSpace(opts.RepoDirHostPath) != "" {
		mounts = append(mounts, runtime.BindMount{
			Source:   opts.RepoDirHostPath,
			Target:   WorkerRepoDir,
			ReadOnly: true,
		})
	}
	if strings.TrimSpace(opts.ControlDirHostPath) != "" {
		mounts = append(mounts, runtime.BindMount{
			Source:   opts.ControlDirHostPath,
			Target:   WorkerControlDir,
			ReadOnly: true,
		})
	}
	if strings.TrimSpace(opts.OutputDirHostPath) != "" {
		mounts = append(mounts, runtime.BindMount{
			Source:   opts.OutputDirHostPath,
			Target:   WorkerOutDir,
			ReadOnly: false,
		})
	}

	return runtime.ContainerSpec{
		Name:       fmt.Sprintf("sentriq-worker-%s-a%d", execID, in.Job.AttemptNumber),
		Image:      opts.ImageRef,
		Command:    append([]string(nil), opts.Command...),
		Env:        envMap,
		WorkingDir: "/work",
		Labels: runtime.LabelSpec{
			ExecutionID:   execID,
			WorkerID:      workerID,
			AttemptNumber: in.Job.AttemptNumber,
			WorkerType:    in.Job.WorkerType,
			DBScope:       opts.DBScope,
			InstanceID:    opts.InstanceID,
		},
		Security:  secCfg,
		Resources: preset,
		Mounts:    mounts,
		Tmpfs: []runtime.TmpfsMount{{
			Target: "/tmp",
			SizeMB: preset.TmpfsSizeMB,
			Exec:   false,
			Suid:   false,
		}},
	}, nil
}

// RuntimeAuditObserver adapts runtime.Observer events into SENTRIQ's append-only audit log
// without storing host filesystem paths or sensitive credentials.
type RuntimeAuditObserver struct {
	db    *sql.DB
	audit AuditRecorder
}

// NewRuntimeAuditObserver builds a runtime.Observer backed by DB + AuditRecorder.
func NewRuntimeAuditObserver(db *sql.DB, audit AuditRecorder) (*RuntimeAuditObserver, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	return &RuntimeAuditObserver{db: db, audit: audit}, nil
}

// RecordRuntimeEvent persists sanitized container lifecycle telemetry into audit_logs.
func (o *RuntimeAuditObserver) RecordRuntimeEvent(ctx context.Context, ev runtime.Event) {
	execID, ok := project.NormalizeUUID(ev.ExecutionID)
	if !ok {
		return
	}

	txCtx, cancel := context.WithTimeout(ctx, DefaultTxTimeout)
	defer cancel()

	var projectID string
	if err := o.db.QueryRowContext(txCtx,
		`SELECT project_id::text FROM execution_jobs WHERE id = $1::uuid`, execID,
	).Scan(&projectID); err != nil {
		return
	}

	tx, err := o.db.BeginTx(txCtx, nil)
	if err != nil {
		return
	}
	defer func() {
		_ = tx.Rollback()
	}()

	meta := map[string]any{
		"worker_id":      ev.WorkerID,
		"attempt_number": ev.AttemptNumber,
	}
	if ev.ImageDigest != "" {
		meta["image_digest"] = ev.ImageDigest
	}
	if ev.ExitCode != nil {
		meta["exit_code"] = *ev.ExitCode
	}
	if ev.DurationMS > 0 {
		meta["duration_ms"] = ev.DurationMS
	}
	if ev.FailureClassification != "" {
		meta["failure_classification"] = ev.FailureClassification
	}
	if ev.Error != "" {
		meta["error"] = normalizeMessage(ev.Error)
	}

	if _, err := o.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  ev.EventType,
		EntityType: "execution_jobs",
		EntityID:   execID,
		ProjectID:  &projectID,
		Metadata:   meta,
	}); err != nil {
		return
	}
	_ = tx.Commit()
}
