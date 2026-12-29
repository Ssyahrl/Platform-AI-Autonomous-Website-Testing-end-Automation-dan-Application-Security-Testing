// Package runtime implements SENTRIQ's hardened Docker Engine container runtime foundation,
// enforcing non-root execution, read-only rootfs, capability dropping, resource limits,
// immutable SHA-256 image digest verification, label ownership checks, and controlled lifecycle cleanup.
package runtime

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrRuntimeUnavailable indicates the Docker daemon cannot be reached or initialized.
	ErrRuntimeUnavailable = errors.New("runtime: container daemon unavailable")
	// ErrValidation indicates malformed runtime configuration, image ref, labels, or arguments.
	ErrValidation = errors.New("runtime: validation failed")
	// ErrSecurityPolicyViolation indicates a container specification attempted to bypass mandatory hardening.
	ErrSecurityPolicyViolation = errors.New("runtime: security policy violation")
	// ErrResourcePolicyExceeded indicates requested resource limits exceed server-side maximum bounds.
	ErrResourcePolicyExceeded = errors.New("runtime: resource policy exceeds maximum bounds")
	// ErrImageNotFound indicates the pinned container image does not exist in the local daemon cache.
	ErrImageNotFound = errors.New("runtime: container image not found")
	// ErrImageDigestMismatch indicates the local image exists but its digest does not match the expected SHA-256 pin.
	ErrImageDigestMismatch = errors.New("runtime: container image digest mismatch")
	// ErrContainerNotFound indicates the target container does not exist.
	ErrContainerNotFound = errors.New("runtime: container not found")
	// ErrContainerNotOwned indicates the container lacks valid SENTRIQ ownership labels and cannot be managed.
	ErrContainerNotOwned = errors.New("runtime: container is not owned by SENTRIQ")
	// ErrContainerCreateFailed indicates Docker failed to create the hardened worker container.
	ErrContainerCreateFailed = errors.New("runtime: container creation failed")
	// ErrContainerStartFailed indicates Docker failed to start the created container.
	ErrContainerStartFailed = errors.New("runtime: container start failed")
	// ErrContainerStopTimeout indicates the container did not exit gracefully within the stop timeout.
	ErrContainerStopTimeout = errors.New("runtime: container graceful stop timed out")
	// ErrContainerRemoveFailed indicates Docker failed to remove the container.
	ErrContainerRemoveFailed = errors.New("runtime: container removal failed")
	// ErrContainerRemoveInProgress indicates Docker reported removal already in progress and did not confirm removal before the wait deadline.
	ErrContainerRemoveInProgress = errors.New("runtime: container removal already in progress")
)

// Failure classification constants aligned with execution_jobs.failure_classification.
const (
	FailureInfraStartup = "infra_startup_failure"
	FailureTimeout      = "timeout"
	FailureWorkerCrash  = "worker_crash"
)

// Observer receives sanitized runtime lifecycle events for logging and audit recording.
type Observer interface {
	RecordRuntimeEvent(ctx context.Context, ev Event)
}

// ContainerRuntime abstracts container lifecycle management away from Docker SDK specifics.
type ContainerRuntime interface {
	Ping(ctx context.Context) error
	CreateContainer(ctx context.Context, spec ContainerSpec) (ContainerHandle, error)
	StartContainer(ctx context.Context, containerID string) error
	InspectContainer(ctx context.Context, containerID string) (ContainerInfo, error)
	WaitContainer(ctx context.Context, containerID string) (WaitResult, error)
	StopContainer(ctx context.Context, containerID string, gracefulTimeout time.Duration) (StopResult, error)
	RemoveContainer(ctx context.Context, containerID string, opts RemoveOptions) error
	Close() error
}

// ContainerLogLine represents a single demultiplexed stdout/stderr line from a managed container.
type ContainerLogLine struct {
	Stream    string
	Line      string
	Timestamp time.Time
}

// LogStreamOptions configures bounded host-side Docker log streaming.
type LogStreamOptions struct {
	Follow       bool
	Tail         string
	Since        time.Time
	MaxLineBytes int
}

// ContainerLogStreamer is an optional capability interface implemented by runtimes
// that support demultiplexed stdout/stderr log streaming.
type ContainerLogStreamer interface {
	StreamContainerLogs(ctx context.Context, containerID string, opts LogStreamOptions, onLine func(ContainerLogLine)) error
}

// ExecIsolationRuntime extends ContainerRuntime with per-execution isolated internal Docker
// bridge networks and dedicated per-execution Controlled Egress Proxy container management.
type ExecIsolationRuntime interface {
	ContainerRuntime
	CreateIsolatedExecNetwork(ctx context.Context, executionID string, attemptNumber int) (ExecNetwork, error)
	RemoveIsolatedExecNetwork(ctx context.Context, networkName string) error
	LaunchExecProxyContainer(ctx context.Context, spec ProxyContainerSpec) (ContainerHandle, error)
	ListManagedContainers(ctx context.Context) ([]ManagedContainerInfo, error)
	ListExecNetworks(ctx context.Context) ([]string, error)
}

// ExecNetwork describes an ephemeral per-execution Docker bridge network with Internal=true.
type ExecNetwork struct {
	Name    string
	Subnet  string
	Gateway string
	ProxyIP string
}

// ProxyContainerSpec configures a hardened ephemeral per-execution Controlled Egress Proxy container.
type ProxyContainerSpec struct {
	ExecutionID        string
	AttemptNumber      int
	DBScope            string
	InstanceID         string
	Image              string
	User               string
	ExecNetwork        ExecNetwork
	LabNetwork         string
	ExternalNetwork    string
	SocketHostDir      string
	AdminToken         string `json:"-"` // #nosec G117 -- runtime internal admin bearer token; never logged or passed to workers
	HMACSecret         string `json:"-"` // #nosec G117 -- runtime internal HMAC key; never logged or passed to workers
	LabSubnetCIDR      string
	ExternalSubnetCIDR string
	EgressProxyPort    int
}

// ManagedContainerInfo summarizes an active or exited SENTRIQ-managed container for orphan recovery.
type ManagedContainerInfo struct {
	ID            string
	Name          string
	ExecutionID   string
	Component     string
	AttemptNumber int
	DBScope       string
	InstanceID    string
	Labels        map[string]string
	Running       bool
}

// ImageRef represents a strictly digest-pinned container image reference.
type ImageRef struct {
	Raw                  string
	Repository           string
	NormalizedRepository string
	Tag                  string
	Digest               string // lowercase 64-char sha256 hex without "sha256:" prefix
}

// Canonical returns the immutable repository@sha256:<digest> reference passed to Docker.
func (r ImageRef) Canonical() string {
	return r.Repository + "@sha256:" + r.Digest
}

// NormalizedRepo returns the Docker Hub-normalized canonical repository path.
func (r ImageRef) NormalizedRepo() string {
	if r.NormalizedRepository != "" {
		return r.NormalizedRepository
	}
	return NormalizeImageRepository(r.Repository)
}

// RepositoryAndTag returns repository:tag (or repository when tag is empty).
func (r ImageRef) RepositoryAndTag() string {
	if r.Tag != "" {
		return r.Repository + ":" + r.Tag
	}
	return r.Repository
}

// String returns the original normalized reference string.
func (r ImageRef) String() string {
	return r.Canonical()
}

// ResourcePolicy defines validated CPU, memory, PID, tmpfs, timeout, and log rotation bounds.
type ResourcePolicy struct {
	CPUCores         float64
	MemoryMB         int64
	PidsLimit        int64
	TmpfsSizeMB      int64
	ShmSizeMB        int64
	ExecutionTimeout time.Duration
	StopTimeout      time.Duration
	LogMaxSize       string
	LogMaxFiles      int
}

// SecurityConfig defines mandatory container kernel/filesystem/network isolation settings.
type SecurityConfig struct {
	User            string
	Privileged      bool
	ReadOnlyRootfs  bool
	CapDrop         []string
	CapAdd          []string
	NoNewPrivileges bool
	NetworkMode     string
	PidMode         string
	IpcMode         string
	UTSMode         string
	UsernsMode      string
	AutoRemove      bool
	DNS             []string
	DNSSearch       []string
	ExtraHosts      []string
}

// BindMount defines a validated host-to-container bind mount.
type BindMount struct {
	Source   string
	Target   string
	ReadOnly bool
}

// TmpfsMount defines a controlled ephemeral memory-backed mount inside the container.
type TmpfsMount struct {
	Target string
	SizeMB int64
	Exec   bool
	Suid   bool
}

// LabelSpec identifies SENTRIQ ownership metadata attached to worker containers (never secrets).
type LabelSpec struct {
	ExecutionID   string
	WorkerID      string
	AttemptNumber int
	WorkerType    string
	DBScope       string
	InstanceID    string
	Extra         map[string]string
}

// ContainerSpec describes a worker container prior to fail-closed policy validation.
type ContainerSpec struct {
	Name       string
	Image      string
	Command    []string
	Env        map[string]string
	WorkingDir string
	Labels     LabelSpec
	Security   SecurityConfig
	Resources  ResourcePolicy
	Mounts     []BindMount
	Tmpfs      []TmpfsMount
}

// ContainerHandle identifies a newly created worker container.
type ContainerHandle struct {
	ID          string
	Name        string
	ImageDigest string
	CreatedAt   time.Time
}

// ContainerInfo provides sanitized runtime inspection metadata for a SENTRIQ-owned container.
type ContainerInfo struct {
	ID                   string
	Name                 string
	Image                string
	ImageID              string
	Status               string
	Running              bool
	ExitCode             int
	OOMKilled            bool
	StartedAt            *time.Time
	FinishedAt           *time.Time
	Labels               map[string]string
	ReadOnlyRootfs       bool
	Privileged           bool
	CapDrop              []string
	SecurityOpt          []string
	NetworkMode          string
	User                 string
	PidsLimit            int64
	MemoryBytes          int64
	NanoCPUs             int64
	HasDockerSocketMount bool
}

// WaitResult reports container termination status, exit code, elapsed duration, and classification.
type WaitResult struct {
	ContainerID           string
	ExitCode              int
	OOMKilled             bool
	TimedOut              bool
	Duration              time.Duration
	FailureClassification string
	ErrorMessage          string
}

// StopResult reports how a running worker container stopped.
type StopResult struct {
	ContainerID string
	Graceful    bool
	ForcedKill  bool
	Duration    time.Duration
}

// RemoveOptions controls idempotent container cleanup behavior.
type RemoveOptions struct {
	ForceAfterStopTimeout bool
	GracefulTimeout       time.Duration
	RemoveVolumes         bool
}

// DaemonSecurityStatus describes the validated Docker daemon transport and TLS state.
type DaemonSecurityStatus struct {
	Host                  string
	Scheme                string
	TLSVerify             bool
	TLSApplied            bool
	InsecureSkipVerify    bool
	APIVersionNegotiation bool
	Production            bool
}

// Event carries non-sensitive container lifecycle telemetry for logging and audit hooks.
type Event struct {
	EventType             string
	ExecutionID           string
	WorkerID              string
	AttemptNumber         int
	ContainerID           string
	ImageDigest           string
	ExitCode              *int
	DurationMS            int64
	FailureClassification string
	Error                 string
}
