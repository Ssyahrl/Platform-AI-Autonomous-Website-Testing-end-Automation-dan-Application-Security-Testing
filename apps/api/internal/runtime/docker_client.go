package runtime

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type dockerAPI interface {
	Ping(ctx context.Context) (types.Ping, error)
	NetworkInspect(ctx context.Context, networkID string, options network.InspectOptions) (network.Inspect, error)
	NetworkList(ctx context.Context, options network.ListOptions) ([]network.Summary, error)
	NetworkCreate(ctx context.Context, name string, options network.CreateOptions) (network.CreateResponse, error)
	NetworkRemove(ctx context.Context, networkID string) error
	NetworkConnect(ctx context.Context, networkID, containerID string, config *network.EndpointSettings) error
	ImageInspect(ctx context.Context, imageID string, opts ...client.ImageInspectOption) (image.InspectResponse, error)
	ContainerList(ctx context.Context, options container.ListOptions) ([]container.Summary, error)
	ContainerCreate(ctx context.Context, config *container.Config, hostConfig *container.HostConfig, networkingConfig *network.NetworkingConfig, platform *ocispec.Platform, containerName string) (container.CreateResponse, error)
	ContainerStart(ctx context.Context, containerID string, options container.StartOptions) error
	ContainerInspect(ctx context.Context, containerID string) (container.InspectResponse, error)
	ContainerWait(ctx context.Context, containerID string, condition container.WaitCondition) (<-chan container.WaitResponse, <-chan error)
	ContainerKill(ctx context.Context, containerID, signal string) error
	ContainerRemove(ctx context.Context, containerID string, options container.RemoveOptions) error
	ContainerLogs(ctx context.Context, container string, options container.LogsOptions) (io.ReadCloser, error)
	HTTPClient() *http.Client
	Close() error
}

// DockerRuntimeConfig configures Control Plane Docker Engine connectivity and safety bounds.
// Docker daemon access MUST remain strictly confined to the Control Plane runtime layer.
type DockerRuntimeConfig struct {
	DockerHost             string
	TLSVerify              bool
	CertPath               string
	Production             bool
	AllowedInternalNetwork string
	MaxResourcePolicy      ResourcePolicy
	// OwnerDBScope is an opaque 32-hex-char SHA-256 fingerprint identifying the owning database.
	// Required fail-closed for all container/network creation, inspection, listing, and cleanup.
	OwnerDBScope string
	// OwnerInstanceID is a unique, stable identifier for this manager/runtime lifecycle.
	OwnerInstanceID string
}

// DockerOption customizes DockerRuntime behavior.
type DockerOption func(*DockerRuntime)

// WithOwnershipScope configures the validated opaque database scope and instance ID on DockerRuntime.
func WithOwnershipScope(dbScope, instanceID string) DockerOption {
	return func(r *DockerRuntime) {
		if norm, err := ValidateDBScope(dbScope); err == nil {
			r.ownerDBScope = norm
		}
		if normID, err := ValidateInstanceID(instanceID); err == nil {
			r.ownerInstanceID = normID
		}
	}
}

// WithLogger sets a structured logger for sanitized runtime lifecycle telemetry.
func WithLogger(logger *slog.Logger) DockerOption {
	return func(r *DockerRuntime) {
		if logger != nil {
			r.logger = logger
		}
	}
}

// WithObserver registers an observer for runtime container lifecycle & audit events.
func WithObserver(obs Observer) DockerOption {
	return func(r *DockerRuntime) {
		if obs != nil {
			r.observer = obs
		}
	}
}

// WithClock overrides the UTC clock used for duration and telemetry timestamps.
func WithClock(fn func() time.Time) DockerOption {
	return func(r *DockerRuntime) {
		if fn != nil {
			r.nowFn = fn
		}
	}
}

// DockerRuntime implements ContainerRuntime using the official Docker Engine Go SDK.
type DockerRuntime struct {
	cli                dockerAPI
	allowedInternalNet string
	maxResources       ResourcePolicy
	ownerDBScope       string
	ownerInstanceID    string
	daemonStatus       DaemonSecurityStatus
	logger             *slog.Logger
	observer           Observer
	nowFn              func() time.Time
}

// NewDockerRuntime initializes a hardened Docker Engine runtime adapter using API version negotiation
// and fail-closed daemon connectivity/TLS validation (without unvalidated client.FromEnv bypasses).
func NewDockerRuntime(cfg DockerRuntimeConfig, opts ...DockerOption) (*DockerRuntime, error) {
	allowedNet := strings.TrimSpace(cfg.AllowedInternalNetwork)
	if allowedNet == "" {
		allowedNet = DefaultWorkerInternalNetwork
	}
	if isForbiddenNetworkMode(allowedNet) {
		return nil, fmt.Errorf("%w: allowed internal network %q is prohibited", ErrSecurityPolicyViolation, allowedNet)
	}

	maxCap := ServerMaxResourcePolicy()
	if cfg.MaxResourcePolicy != (ResourcePolicy{}) {
		validatedCap, err := ValidateResourcePolicy(cfg.MaxResourcePolicy, ServerMaxResourcePolicy())
		if err != nil {
			return nil, err
		}
		maxCap = validatedCap
	}

	var ownerScope, ownerInstance string
	var err error
	if strings.TrimSpace(cfg.OwnerDBScope) != "" {
		ownerScope, err = ValidateDBScope(cfg.OwnerDBScope)
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.OwnerInstanceID) != "" {
		ownerInstance, err = ValidateInstanceID(cfg.OwnerInstanceID)
		if err != nil {
			return nil, err
		}
	}

	resolvedDaemon, err := ResolveAndValidateDockerDaemonConfig(DockerDaemonSettings{
		DockerHost: cfg.DockerHost,
		TLSVerify:  cfg.TLSVerify,
		CertPath:   cfg.CertPath,
		Production: cfg.Production,
	}, os.Getenv)
	if err != nil {
		return nil, err
	}

	clientOpts := []client.Opt{
		client.WithHost(resolvedDaemon.Host),
		client.WithAPIVersionNegotiation(),
	}
	if resolvedDaemon.Scheme == "tcp" || resolvedDaemon.TLSVerify {
		clientOpts = append(clientOpts, client.WithTLSClientConfig(
			resolvedDaemon.CACertFile,
			resolvedDaemon.CertFile,
			resolvedDaemon.KeyFile,
		))
	}

	cli, err := client.NewClientWithOpts(clientOpts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRuntimeUnavailable, err)
	}

	tlsApplied := resolvedDaemon.Scheme == "tcp" || resolvedDaemon.TLSVerify
	status := DaemonSecurityStatus{
		Host:                  resolvedDaemon.Host,
		Scheme:                resolvedDaemon.Scheme,
		TLSVerify:             resolvedDaemon.TLSVerify,
		TLSApplied:            tlsApplied,
		InsecureSkipVerify:    !tlsApplied && resolvedDaemon.Scheme != "unix",
		APIVersionNegotiation: true,
		Production:            resolvedDaemon.Production,
	}

	rt, err := newDockerRuntimeWithClient(cli, allowedNet, maxCap, status, opts...)
	if err != nil {
		return nil, err
	}
	if ownerScope != "" {
		rt.ownerDBScope = ownerScope
	}
	if ownerInstance != "" {
		rt.ownerInstanceID = ownerInstance
	}
	return rt, nil
}

func newDockerRuntimeWithClient(cli dockerAPI, allowedNet string, maxCap ResourcePolicy, status DaemonSecurityStatus, opts ...DockerOption) (*DockerRuntime, error) {
	if cli == nil {
		return nil, ErrRuntimeUnavailable
	}
	rt := &DockerRuntime{
		cli:                cli,
		allowedInternalNet: allowedNet,
		maxResources:       maxCap,
		daemonStatus:       status,
		logger:             slog.Default(),
		nowFn:              func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(rt)
		}
	}
	return rt, nil
}

// OwnerDBScope returns the configured opaque database scope fingerprint bound to this runtime.
func (r *DockerRuntime) OwnerDBScope() string {
	return r.ownerDBScope
}

// OwnerInstanceID returns the configured manager instance identifier bound to this runtime.
func (r *DockerRuntime) OwnerInstanceID() string {
	return r.ownerInstanceID
}

// resolveCreateOwnership validates that the runtime has an ownership scope configured and prevents
// callers from spoofing a mismatched sentriq.db_scope or sentriq.instance_id label.
func (r *DockerRuntime) resolveCreateOwnership(specDBScope, specInstanceID string) (string, string, error) {
	if r.ownerDBScope == "" || r.ownerInstanceID == "" {
		return "", "", fmt.Errorf("%w: runtime owner db_scope and instance_id must be configured", ErrSecurityPolicyViolation)
	}
	wantScope := r.ownerDBScope
	if strings.TrimSpace(specDBScope) != "" {
		normSpecScope, err := ValidateDBScope(specDBScope)
		if err != nil {
			return "", "", err
		}
		if normSpecScope != wantScope {
			return "", "", fmt.Errorf("%w: container spec db_scope does not match runtime owner scope", ErrSecurityPolicyViolation)
		}
	}
	wantInst := r.ownerInstanceID
	if strings.TrimSpace(specInstanceID) != "" {
		normSpecInst, err := ValidateInstanceID(specInstanceID)
		if err != nil {
			return "", "", err
		}
		if normSpecInst != wantInst {
			return "", "", fmt.Errorf("%w: container spec instance_id does not match runtime owner instance", ErrSecurityPolicyViolation)
		}
	}
	return wantScope, wantInst, nil
}

// DaemonSecurityStatus returns the validated Docker daemon transport and TLS enforcement metadata.
func (r *DockerRuntime) DaemonSecurityStatus() DaemonSecurityStatus {
	return r.daemonStatus
}

// Close releases underlying Docker SDK transport connections.
func (r *DockerRuntime) Close() error {
	if r.cli == nil {
		return nil
	}
	return r.cli.Close()
}

// Ping verifies connectivity to the Docker Engine daemon.
func (r *DockerRuntime) Ping(ctx context.Context) error {
	if r.cli == nil {
		return ErrRuntimeUnavailable
	}
	if _, err := r.cli.Ping(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrRuntimeUnavailable, err)
	}
	return nil
}

// CreateContainer validates security & resource policies, verifies the pinned SHA-256 image digest,
// attaches deterministic SENTRIQ ownership labels, and creates an isolated worker container.
func (r *DockerRuntime) CreateContainer(ctx context.Context, spec ContainerSpec) (ContainerHandle, error) {
	ownerScope, ownerInst, err := r.resolveCreateOwnership(spec.Labels.DBScope, spec.Labels.InstanceID)
	if err != nil {
		r.emitEvent(ctx, Event{
			EventType:     "runtime.create_rejected",
			ExecutionID:   spec.Labels.ExecutionID,
			WorkerID:      spec.Labels.WorkerID,
			AttemptNumber: spec.Labels.AttemptNumber,
			Error:         err.Error(),
		})
		return ContainerHandle{}, err
	}
	spec.Labels.DBScope = ownerScope
	spec.Labels.InstanceID = ownerInst

	validated, err := ValidateContainerSpec(spec, r.allowedInternalNet, r.maxResources)
	if err != nil {
		r.emitEvent(ctx, Event{
			EventType:     "runtime.create_rejected",
			ExecutionID:   spec.Labels.ExecutionID,
			WorkerID:      spec.Labels.WorkerID,
			AttemptNumber: spec.Labels.AttemptNumber,
			Error:         err.Error(),
		})
		return ContainerHandle{}, err
	}

	if err := r.verifyInternalNetwork(ctx, validated.Security.NetworkMode); err != nil {
		r.emitEvent(ctx, Event{
			EventType:     "runtime.create_rejected",
			ExecutionID:   validated.Labels[LabelExecutionID],
			WorkerID:      validated.Labels[LabelWorkerID],
			AttemptNumber: spec.Labels.AttemptNumber,
			Error:         err.Error(),
		})
		return ContainerHandle{}, err
	}

	verifiedImg, err := r.verifyImageDigest(ctx, validated.Image)
	if err != nil {
		r.emitEvent(ctx, Event{
			EventType:     "runtime.create_failed",
			ExecutionID:   validated.Labels[LabelExecutionID],
			WorkerID:      validated.Labels[LabelWorkerID],
			AttemptNumber: spec.Labels.AttemptNumber,
			ImageDigest:   "sha256:" + validated.Image.Digest,
			Error:         err.Error(),
		})
		return ContainerHandle{}, err
	}

	containerCfg := &container.Config{
		Image:           verifiedImg.ref,
		Cmd:             validated.Command,
		Env:             validated.Env,
		WorkingDir:      validated.WorkingDir,
		User:            validated.Security.User,
		Labels:          validated.Labels,
		AttachStdout:    false,
		AttachStderr:    false,
		AttachStdin:     false,
		Tty:             false,
		NetworkDisabled: validated.Security.NetworkMode == NetworkNone,
	}

	tmpfsMap := make(map[string]string, len(validated.Tmpfs))
	for _, tm := range validated.Tmpfs {
		tmpfsMap[tm.Target] = fmt.Sprintf("rw,noexec,nosuid,nodev,size=%dm", tm.SizeMB)
	}

	mounts := make([]mount.Mount, 0, len(validated.Mounts))
	for _, bm := range validated.Mounts {
		mounts = append(mounts, mount.Mount{
			Type:     mount.TypeBind,
			Source:   bm.Source,
			Target:   bm.Target,
			ReadOnly: bm.ReadOnly,
		})
	}

	memBytes := validated.Resources.MemoryMB * 1024 * 1024
	nanoCPUs := int64(math.Round(validated.Resources.CPUCores * 1e9))
	pidsLimit := validated.Resources.PidsLimit
	stopSecs := int(validated.Resources.StopTimeout.Seconds())

	hostCfg := &container.HostConfig{
		Privileged:     false,
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		AutoRemove:     false,
		NetworkMode:    container.NetworkMode(validated.Security.NetworkMode),
		PidMode:        container.PidMode(validated.Security.PidMode),
		IpcMode:        container.IpcMode(validated.Security.IpcMode),
		UTSMode:        container.UTSMode(validated.Security.UTSMode),
		UsernsMode:     container.UsernsMode(validated.Security.UsernsMode),
		Tmpfs:          tmpfsMap,
		Mounts:         mounts,
		LogConfig: container.LogConfig{
			Type: "json-file",
			Config: map[string]string{
				"max-size": validated.Resources.LogMaxSize,
				"max-file": fmt.Sprintf("%d", validated.Resources.LogMaxFiles),
			},
		},
		Resources: container.Resources{
			NanoCPUs:   nanoCPUs,
			Memory:     memBytes,
			MemorySwap: memBytes, // Disable unbounded swap usage above Memory limit.
			PidsLimit:  &pidsLimit,
		},
	}
	if validated.Resources.ShmSizeMB > 0 {
		hostCfg.ShmSize = validated.Resources.ShmSizeMB * 1024 * 1024
	}
	if len(validated.Security.DNS) > 0 {
		hostCfg.DNS = append([]string(nil), validated.Security.DNS...)
		hostCfg.DNSOptions = []string{"ndots:0"}
	}
	if len(validated.Security.DNSSearch) > 0 {
		hostCfg.DNSSearch = append([]string(nil), validated.Security.DNSSearch...)
	}
	if len(validated.Security.ExtraHosts) > 0 {
		hostCfg.ExtraHosts = append([]string(nil), validated.Security.ExtraHosts...)
	}
	containerCfg.StopTimeout = &stopSecs

	var netCfg *network.NetworkingConfig
	if validated.Security.NetworkMode != NetworkNone {
		netCfg = &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				validated.Security.NetworkMode: {},
			},
		}
	}

	resp, err := r.cli.ContainerCreate(ctx, containerCfg, hostCfg, netCfg, nil, validated.Name)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return ContainerHandle{}, fmt.Errorf("%w: %v", ErrImageNotFound, err)
		}
		r.emitEvent(ctx, Event{
			EventType:             "runtime.create_failed",
			ExecutionID:           validated.Labels[LabelExecutionID],
			WorkerID:              validated.Labels[LabelWorkerID],
			AttemptNumber:         spec.Labels.AttemptNumber,
			ImageDigest:           "sha256:" + validated.Image.Digest,
			FailureClassification: FailureInfraStartup,
			Error:                 err.Error(),
		})
		return ContainerHandle{}, fmt.Errorf("%w: %v", ErrContainerCreateFailed, err)
	}

	if err := r.verifyCreatedContainerImage(ctx, resp.ID, verifiedImg, validated.Image); err != nil {
		_ = r.cli.ContainerRemove(ctx, resp.ID, container.RemoveOptions{Force: true})
		r.emitEvent(ctx, Event{
			EventType:     "runtime.create_failed",
			ExecutionID:   validated.Labels[LabelExecutionID],
			WorkerID:      validated.Labels[LabelWorkerID],
			AttemptNumber: spec.Labels.AttemptNumber,
			ContainerID:   resp.ID,
			ImageDigest:   "sha256:" + validated.Image.Digest,
			Error:         err.Error(),
		})
		return ContainerHandle{}, err
	}

	handle := ContainerHandle{
		ID:          resp.ID,
		Name:        validated.Name,
		ImageDigest: "sha256:" + validated.Image.Digest,
		CreatedAt:   r.nowFn(),
	}
	r.emitEvent(ctx, Event{
		EventType:     "runtime.container_created",
		ExecutionID:   validated.Labels[LabelExecutionID],
		WorkerID:      validated.Labels[LabelWorkerID],
		AttemptNumber: spec.Labels.AttemptNumber,
		ContainerID:   handle.ID,
		ImageDigest:   handle.ImageDigest,
	})
	return handle, nil
}

type verifiedImageRef struct {
	ref     string
	imageID string
}

func (r *DockerRuntime) verifyInternalNetwork(ctx context.Context, networkMode string) error {
	if networkMode == NetworkNone {
		return nil
	}
	netResp, err := r.cli.NetworkInspect(ctx, networkMode, network.InspectOptions{})
	if err != nil {
		if errdefs.IsNotFound(err) {
			return fmt.Errorf("%w: isolated network %q does not exist", ErrSecurityPolicyViolation, networkMode)
		}
		return fmt.Errorf("%w: inspect network %q: %v", ErrRuntimeUnavailable, networkMode, err)
	}
	if !netResp.Internal || strings.EqualFold(netResp.Driver, "host") || netResp.Ingress || netResp.ConfigOnly {
		return fmt.Errorf("%w: network %q is not an isolated internal network (internal=%t, driver=%s)", ErrSecurityPolicyViolation, networkMode, netResp.Internal, netResp.Driver)
	}
	return nil
}

func (r *DockerRuntime) verifyImageDigest(ctx context.Context, imgRef ImageRef) (verifiedImageRef, error) {
	expectedDigest := "sha256:" + imgRef.Digest

	inspectResp, err := r.cli.ImageInspect(ctx, imgRef.Canonical())
	if err == nil {
		if _, ok := matchManifestRepoDigest(inspectResp, imgRef); ok {
			return verifiedImageRef{
				ref:     imgRef.Canonical(),
				imageID: strings.TrimSpace(inspectResp.ID),
			}, nil
		}
		return verifiedImageRef{}, fmt.Errorf("%w: image %s has no matching manifest RepoDigest for %s (config ID %s cannot substitute for manifest digest)", ErrImageDigestMismatch, imgRef.Canonical(), imgRef.NormalizedRepo(), inspectResp.ID)
	}
	if !errdefs.IsNotFound(err) {
		return verifiedImageRef{}, fmt.Errorf("%w: inspect image %s: %v", ErrRuntimeUnavailable, imgRef.Canonical(), err)
	}

	// Inspect repo:tag solely to report ErrImageDigestMismatch when a tag exists locally with a different
	// manifest digest (or when an image config ID is mistakenly supplied as @sha256:), or to resolve an
	// equivalent Docker Hub short-name RepoDigest. Mutable tags and resp.ID are never accepted or executed.
	repoTag := imgRef.RepositoryAndTag()
	if repoTag == "" {
		return verifiedImageRef{}, fmt.Errorf("%w: %s", ErrImageNotFound, imgRef.Canonical())
	}
	localInspect, localErr := r.cli.ImageInspect(ctx, repoTag)
	if localErr != nil {
		if errdefs.IsNotFound(localErr) {
			return verifiedImageRef{}, fmt.Errorf("%w: %s", ErrImageNotFound, imgRef.Canonical())
		}
		return verifiedImageRef{}, fmt.Errorf("%w: inspect image %s: %v", ErrRuntimeUnavailable, repoTag, localErr)
	}
	if matchedRD, ok := matchManifestRepoDigest(localInspect, imgRef); ok {
		return verifiedImageRef{
			ref:     matchedRD,
			imageID: strings.TrimSpace(localInspect.ID),
		}, nil
	}
	return verifiedImageRef{}, fmt.Errorf("%w: image %s manifest digest mismatch (want %s for %s; config ID %s rejected)", ErrImageDigestMismatch, repoTag, expectedDigest, imgRef.NormalizedRepo(), localInspect.ID)
}

func matchManifestRepoDigest(resp image.InspectResponse, imgRef ImageRef) (string, bool) {
	wantDigest := "sha256:" + strings.ToLower(imgRef.Digest)
	wantNormRepo := imgRef.NormalizedRepo()
	for _, rawRD := range resp.RepoDigests {
		rd := strings.TrimSpace(rawRD)
		atIdx := strings.LastIndex(rd, "@")
		if atIdx <= 0 {
			continue
		}
		rdRepo := rd[:atIdx]
		rdDigest := strings.ToLower(rd[atIdx+1:])
		if rdDigest != wantDigest {
			continue
		}
		if NormalizeImageRepository(rdRepo) == wantNormRepo {
			return rd, true
		}
	}
	return "", false
}

func (r *DockerRuntime) verifyCreatedContainerImage(ctx context.Context, containerID string, verified verifiedImageRef, expected ImageRef) error {
	created, err := r.cli.ContainerInspect(ctx, containerID)
	if err != nil {
		return fmt.Errorf("%w: post-create container inspect failed: %v", ErrRuntimeUnavailable, err)
	}
	if created.Config == nil {
		return fmt.Errorf("%w: created container missing config", ErrImageDigestMismatch)
	}
	if err := ValidateOwnedLabelsForScope(created.Config.Labels, r.ownerDBScope); err != nil {
		return err
	}
	wantSuffix := "@sha256:" + strings.ToLower(expected.Digest)
	if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(created.Config.Image)), wantSuffix) ||
		!strings.EqualFold(strings.TrimSpace(created.Config.Image), strings.TrimSpace(verified.ref)) {
		return fmt.Errorf("%w: created container config image %q does not match verified pinned ref %q", ErrImageDigestMismatch, created.Config.Image, verified.ref)
	}
	if verified.imageID != "" && !strings.EqualFold(strings.TrimSpace(created.Image), strings.TrimSpace(verified.imageID)) {
		return fmt.Errorf("%w: created container resolved image ID %q does not match verified image ID %q", ErrImageDigestMismatch, created.Image, verified.imageID)
	}
	return nil
}

// StartContainer starts a SENTRIQ-owned container after verifying ownership labels.
func (r *DockerRuntime) StartContainer(ctx context.Context, containerID string) error {
	info, err := r.InspectContainer(ctx, containerID)
	if err != nil {
		return err
	}
	if err := r.cli.ContainerStart(ctx, info.ID, container.StartOptions{}); err != nil {
		r.emitEvent(ctx, Event{
			EventType:             "runtime.start_failed",
			ExecutionID:           info.Labels[LabelExecutionID],
			WorkerID:              info.Labels[LabelWorkerID],
			ContainerID:           info.ID,
			FailureClassification: FailureInfraStartup,
			Error:                 err.Error(),
		})
		return fmt.Errorf("%w: %v", ErrContainerStartFailed, err)
	}
	r.emitEvent(ctx, Event{
		EventType:   "runtime.container_started",
		ExecutionID: info.Labels[LabelExecutionID],
		WorkerID:    info.Labels[LabelWorkerID],
		ContainerID: info.ID,
	})
	return nil
}

// InspectContainer inspects a container and rejects any container lacking valid SENTRIQ ownership labels.
func (r *DockerRuntime) InspectContainer(ctx context.Context, containerID string) (ContainerInfo, error) {
	if r.cli == nil {
		return ContainerInfo{}, ErrRuntimeUnavailable
	}
	id := strings.TrimSpace(containerID)
	if id == "" {
		return ContainerInfo{}, fmt.Errorf("%w: container_id required", ErrValidation)
	}

	if r.ownerDBScope == "" {
		return ContainerInfo{}, ErrContainerNotOwned
	}
	resp, err := r.cli.ContainerInspect(ctx, id)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return ContainerInfo{}, ErrContainerNotFound
		}
		return ContainerInfo{}, fmt.Errorf("%w: inspect container: %v", ErrRuntimeUnavailable, err)
	}
	if resp.Config == nil {
		return ContainerInfo{}, ErrContainerNotOwned
	}
	if err := ValidateOwnedLabelsForScope(resp.Config.Labels, r.ownerDBScope); err != nil {
		return ContainerInfo{}, err
	}

	return mapInspectResponse(resp), nil
}

func mapInspectResponse(resp container.InspectResponse) ContainerInfo {
	info := ContainerInfo{
		ID:      resp.ID,
		Name:    strings.TrimPrefix(resp.Name, "/"),
		Image:   resp.Config.Image,
		ImageID: resp.Image,
		User:    resp.Config.User,
		Labels:  copyStringMap(resp.Config.Labels),
	}
	if resp.State != nil {
		info.Status = resp.State.Status
		info.Running = resp.State.Running
		info.ExitCode = resp.State.ExitCode
		info.OOMKilled = resp.State.OOMKilled
		info.StartedAt = parseDockerTimestamp(resp.State.StartedAt)
		info.FinishedAt = parseDockerTimestamp(resp.State.FinishedAt)
	}
	if resp.HostConfig != nil {
		info.ReadOnlyRootfs = resp.HostConfig.ReadonlyRootfs
		info.Privileged = resp.HostConfig.Privileged
		info.CapDrop = append([]string(nil), resp.HostConfig.CapDrop...)
		info.SecurityOpt = append([]string(nil), resp.HostConfig.SecurityOpt...)
		info.NetworkMode = string(resp.HostConfig.NetworkMode)
		info.MemoryBytes = resp.HostConfig.Memory
		info.NanoCPUs = resp.HostConfig.NanoCPUs
		if resp.HostConfig.PidsLimit != nil {
			info.PidsLimit = *resp.HostConfig.PidsLimit
		}
	}
	for _, mp := range resp.Mounts {
		if strings.Contains(strings.ToLower(mp.Source), "docker.sock") ||
			strings.Contains(strings.ToLower(mp.Destination), "docker.sock") {
			info.HasDockerSocketMount = true
			break
		}
	}
	return info
}

func parseDockerTimestamp(raw string) *time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "0001-01-01") {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return nil
	}
	utc := t.UTC()
	return &utc
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// WaitContainer waits for a SENTRIQ-owned container to exit, classifying exit code and timeout outcomes.
func (r *DockerRuntime) WaitContainer(ctx context.Context, containerID string) (WaitResult, error) {
	info, err := r.InspectContainer(ctx, containerID)
	if err != nil {
		return WaitResult{}, err
	}

	started := r.nowFn()
	waitCh, errCh := r.cli.ContainerWait(ctx, info.ID, container.WaitConditionNotRunning)

	select {
	case <-ctx.Done():
		elapsed := r.nowFn().Sub(started)
		failClass := FailureTimeout
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			failClass = FailureWorkerCrash
		}
		r.emitEvent(ctx, Event{
			EventType:             "runtime.wait_aborted",
			ExecutionID:           info.Labels[LabelExecutionID],
			WorkerID:              info.Labels[LabelWorkerID],
			ContainerID:           info.ID,
			DurationMS:            elapsed.Milliseconds(),
			FailureClassification: failClass,
			Error:                 ctx.Err().Error(),
		})
		return WaitResult{
			ContainerID:           info.ID,
			TimedOut:              errors.Is(ctx.Err(), context.DeadlineExceeded),
			Duration:              elapsed,
			FailureClassification: failClass,
			ErrorMessage:          ctx.Err().Error(),
		}, ctx.Err()

	case wErr := <-errCh:
		if wErr != nil {
			if errdefs.IsNotFound(wErr) {
				return WaitResult{}, ErrContainerNotFound
			}
			return WaitResult{}, fmt.Errorf("%w: wait container: %v", ErrRuntimeUnavailable, wErr)
		}
		return WaitResult{}, fmt.Errorf("%w: wait channel closed without status", ErrRuntimeUnavailable)

	case status := <-waitCh:
		elapsed := r.nowFn().Sub(started)
		inspectCtx, cancelInspect := context.WithTimeout(context.Background(), 2*time.Second)
		postInfo, inspectErr := r.InspectContainer(inspectCtx, info.ID)
		cancelInspect()
		oomKilled := false
		if inspectErr == nil {
			oomKilled = postInfo.OOMKilled
			if postInfo.StartedAt != nil && postInfo.FinishedAt != nil && !postInfo.FinishedAt.Before(*postInfo.StartedAt) {
				elapsed = postInfo.FinishedAt.Sub(*postInfo.StartedAt)
			}
		}

		exitCode := int(status.StatusCode)
		var failClass string
		var errMsg string
		if status.Error != nil && strings.TrimSpace(status.Error.Message) != "" {
			errMsg = status.Error.Message
		}
		if exitCode != 0 || oomKilled {
			failClass = FailureWorkerCrash
			if errMsg == "" {
				if oomKilled {
					errMsg = "worker container terminated by OOM killer"
				} else {
					errMsg = fmt.Sprintf("worker container exited with code %d", exitCode)
				}
			}
		}

		r.emitEvent(ctx, Event{
			EventType:             "runtime.container_exited",
			ExecutionID:           info.Labels[LabelExecutionID],
			WorkerID:              info.Labels[LabelWorkerID],
			ContainerID:           info.ID,
			ExitCode:              &exitCode,
			DurationMS:            elapsed.Milliseconds(),
			FailureClassification: failClass,
			Error:                 errMsg,
		})
		return WaitResult{
			ContainerID:           info.ID,
			ExitCode:              exitCode,
			OOMKilled:             oomKilled,
			Duration:              elapsed,
			FailureClassification: failClass,
			ErrorMessage:          errMsg,
		}, nil
	}
}

// StopContainer attempts a graceful SIGTERM stop bounded by gracefulTimeout.
// It returns ErrContainerStopTimeout if the container fails to exit within the grace period.
func (r *DockerRuntime) StopContainer(ctx context.Context, containerID string, gracefulTimeout time.Duration) (StopResult, error) {
	info, err := r.InspectContainer(ctx, containerID)
	if err != nil {
		return StopResult{}, err
	}
	if !info.Running {
		return StopResult{
			ContainerID: info.ID,
			Graceful:    true,
			ForcedKill:  false,
		}, nil
	}

	grace := gracefulTimeout
	if grace <= 0 {
		grace = DefaultStopTimeout
	}
	if grace > MaxStopTimeout {
		grace = MaxStopTimeout
	}

	started := r.nowFn()
	waitCtx, cancelWait := context.WithTimeout(ctx, grace)
	defer cancelWait()

	waitCh, errCh := r.cli.ContainerWait(waitCtx, info.ID, container.WaitConditionNotRunning)
	if killErr := r.cli.ContainerKill(waitCtx, info.ID, "SIGTERM"); killErr != nil {
		if errdefs.IsNotFound(killErr) {
			return StopResult{}, ErrContainerNotFound
		}
		// Re-check whether container exited right as SIGTERM was delivered.
		post, iErr := r.InspectContainer(ctx, info.ID)
		if iErr == nil && !post.Running {
			return StopResult{ContainerID: info.ID, Graceful: true}, nil
		}
		return StopResult{}, fmt.Errorf("%w: send SIGTERM: %v", ErrContainerStopTimeout, killErr)
	}

	select {
	case <-waitCh:
		elapsed := r.nowFn().Sub(started)
		r.emitEvent(ctx, Event{
			EventType:   "runtime.container_stopped",
			ExecutionID: info.Labels[LabelExecutionID],
			WorkerID:    info.Labels[LabelWorkerID],
			ContainerID: info.ID,
			DurationMS:  elapsed.Milliseconds(),
		})
		return StopResult{
			ContainerID: info.ID,
			Graceful:    true,
			ForcedKill:  false,
			Duration:    elapsed,
		}, nil

	case wErr := <-errCh:
		elapsed := r.nowFn().Sub(started)
		if errors.Is(wErr, context.DeadlineExceeded) || errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
			r.emitEvent(ctx, Event{
				EventType:             "runtime.stop_timeout",
				ExecutionID:           info.Labels[LabelExecutionID],
				WorkerID:              info.Labels[LabelWorkerID],
				ContainerID:           info.ID,
				DurationMS:            elapsed.Milliseconds(),
				FailureClassification: FailureTimeout,
				Error:                 "graceful stop timeout exceeded",
			})
			return StopResult{ContainerID: info.ID, Graceful: false, Duration: elapsed}, ErrContainerStopTimeout
		}
		if ctx.Err() != nil {
			return StopResult{}, ctx.Err()
		}
		return StopResult{}, fmt.Errorf("%w: %v", ErrContainerStopTimeout, wErr)

	case <-waitCtx.Done():
		elapsed := r.nowFn().Sub(started)
		if errors.Is(waitCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			r.emitEvent(ctx, Event{
				EventType:             "runtime.stop_timeout",
				ExecutionID:           info.Labels[LabelExecutionID],
				WorkerID:              info.Labels[LabelWorkerID],
				ContainerID:           info.ID,
				DurationMS:            elapsed.Milliseconds(),
				FailureClassification: FailureTimeout,
				Error:                 "graceful stop timeout exceeded",
			})
			return StopResult{ContainerID: info.ID, Graceful: false, Duration: elapsed}, ErrContainerStopTimeout
		}
		return StopResult{}, waitCtx.Err()
	}
}

// RemoveContainer idempotently removes a SENTRIQ-owned container.
// Unknown/unowned containers are rejected with ErrContainerNotOwned.
// If the container is still running, graceful stop is always attempted first; force removal is ONLY
// invoked as an explicit fallback when graceful stop fails/times out and ForceAfterStopTimeout is true.
func (r *DockerRuntime) RemoveContainer(ctx context.Context, containerID string, opts RemoveOptions) error {
	info, err := r.InspectContainer(ctx, containerID)
	if err != nil {
		if errors.Is(err, ErrContainerNotFound) {
			return nil // Idempotent cleanup when container is already removed.
		}
		return err
	}

	forceRemove := false
	if info.Running {
		grace := opts.GracefulTimeout
		if grace <= 0 {
			grace = DefaultStopTimeout
		}
		_, stopErr := r.StopContainer(ctx, info.ID, grace)
		if stopErr != nil {
			if errors.Is(stopErr, ErrContainerNotFound) {
				return nil
			}
			if !opts.ForceAfterStopTimeout {
				return stopErr
			}
			forceRemove = true
		}
	}

	// Re-verify ownership scope immediately before destructive removal to close TOCTOU races.
	if _, err := r.InspectContainer(ctx, info.ID); err != nil {
		if errors.Is(err, ErrContainerNotFound) {
			return nil
		}
		return err
	}
	if err := r.cli.ContainerRemove(ctx, info.ID, container.RemoveOptions{
		Force:         forceRemove,
		RemoveVolumes: opts.RemoveVolumes,
	}); err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		if isRemovalAlreadyInProgress(err) {
			return r.waitForContainerRemoval(ctx, info.ID)
		}
		return fmt.Errorf("%w: %v", ErrContainerRemoveFailed, err)
	}

	r.emitEvent(ctx, Event{
		EventType:   "runtime.container_removed",
		ExecutionID: info.Labels[LabelExecutionID],
		WorkerID:    info.Labels[LabelWorkerID],
		ContainerID: info.ID,
	})
	return nil
}

const (
	defaultRemovalWaitTimeout  = 5 * time.Second
	defaultRemovalPollInterval = 25 * time.Millisecond
)

func isRemovalAlreadyInProgress(err error) bool {
	if err == nil || !errdefs.IsConflict(err) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return (strings.Contains(msg, "removal of container") && strings.Contains(msg, "already in progress")) ||
		strings.Contains(msg, "already being removed")
}

// waitForContainerRemoval confirms whether an already-in-progress Docker removal actually finished.
// Ownership is re-checked if the container is still inspectable; real Docker errors and timeouts fail explicitly.
func (r *DockerRuntime) waitForContainerRemoval(ctx context.Context, containerID string) error {
	waitCtx, cancel := context.WithTimeout(ctx, defaultRemovalWaitTimeout)
	defer cancel()
	ticker := time.NewTicker(defaultRemovalPollInterval)
	defer ticker.Stop()

	for {
		resp, err := r.cli.ContainerInspect(waitCtx, containerID)
		if err != nil {
			if errdefs.IsNotFound(err) {
				return nil
			}
			if waitCtx.Err() != nil {
				return fmt.Errorf("%w: %s", ErrContainerRemoveInProgress, waitCtx.Err())
			}
			return fmt.Errorf("%w: confirm in-progress removal: %v", ErrContainerRemoveFailed, err)
		}
		if resp.Config == nil {
			return ErrContainerNotOwned
		}
		if err := ValidateOwnedLabelsForScope(resp.Config.Labels, r.ownerDBScope); err != nil {
			return err
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("%w: %s", ErrContainerRemoveInProgress, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

const (
	defaultMaxLogLineBytes = 4096
	logTruncatedSuffix     = " [TRUNCATED]"
)

// StreamContainerLogs attaches to a SENTRIQ-owned container's Docker logs stream,
// demultiplexes stdout/stderr via stdcopy.StdCopy, bounds per-line memory to MaxLineBytes
// (default 4096), parses Docker RFC3339Nano timestamps, and exits cleanly on EOF or ctx cancel.
func (r *DockerRuntime) StreamContainerLogs(
	ctx context.Context,
	containerID string,
	opts LogStreamOptions,
	onLine func(ContainerLogLine),
) error {
	if r.cli == nil {
		return ErrRuntimeUnavailable
	}
	if onLine == nil {
		return fmt.Errorf("%w: onLine callback must not be nil", ErrValidation)
	}
	info, err := r.InspectContainer(ctx, containerID)
	if err != nil {
		return err
	}

	maxLine := opts.MaxLineBytes
	if maxLine <= 0 || maxLine > defaultMaxLogLineBytes {
		maxLine = defaultMaxLogLineBytes
	}
	tail := strings.TrimSpace(opts.Tail)
	if tail == "" {
		tail = "200"
	}

	logOpts := container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     opts.Follow,
		Timestamps: true,
		Tail:       tail,
	}
	if !opts.Since.IsZero() {
		logOpts.Since = opts.Since.UTC().Format(time.RFC3339Nano)
	}

	rc, err := r.cli.ContainerLogs(ctx, info.ID, logOpts)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return ErrContainerNotFound
		}
		return fmt.Errorf("%w: stream container logs: %v", ErrRuntimeUnavailable, err)
	}
	stopClose := context.AfterFunc(ctx, func() {
		_ = rc.Close()
	})
	defer func() {
		stopClose()
		_ = rc.Close()
	}()

	outR, outW := io.Pipe()
	errR, errW := io.Pipe()

	var wg sync.WaitGroup
	var callbackMu sync.Mutex
	emitLine := func(streamName, rawLine string) {
		msg, ts := parseDockerLogTimestamp(rawLine)
		msg = truncateBoundedLogLine(msg, maxLine)
		if msg == "" {
			return
		}
		callbackMu.Lock()
		onLine(ContainerLogLine{
			Stream:    streamName,
			Line:      msg,
			Timestamp: ts,
		})
		callbackMu.Unlock()
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		consumeBoundedLogPipe(ctx, outR, maxLine, func(line string) {
			emitLine("stdout", line)
		})
	}()
	go func() {
		defer wg.Done()
		consumeBoundedLogPipe(ctx, errR, maxLine, func(line string) {
			emitLine("stderr", line)
		})
	}()

	_, copyErr := stdcopy.StdCopy(outW, errW, rc)
	_ = outW.Close()
	_ = errW.Close()
	wg.Wait()

	if ctx.Err() != nil {
		return nil
	}
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		return fmt.Errorf("%w: demux container logs: %v", ErrRuntimeUnavailable, copyErr)
	}
	return nil
}

func consumeBoundedLogPipe(ctx context.Context, r *io.PipeReader, maxBytes int, onLine func(string)) {
	defer func() { _ = r.Close() }()
	br := bufio.NewReaderSize(r, maxBytes+128)
	buf := make([]byte, 0, min(maxBytes, 512))

	for {
		if ctx.Err() != nil {
			return
		}
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 && len(buf) < maxBytes {
			remain := maxBytes - len(buf)
			if len(frag) > remain {
				buf = append(buf, frag[:remain]...)
				buf = append(buf, []byte(logTruncatedSuffix)...)
			} else {
				buf = append(buf, frag...)
			}
		} else if isPrefix && len(buf) >= maxBytes && !bytes.HasSuffix(buf, []byte(logTruncatedSuffix)) {
			buf = append(buf, []byte(logTruncatedSuffix)...)
		}

		if !isPrefix && (len(frag) > 0 || len(buf) > 0) {
			onLine(string(buf))
			buf = buf[:0]
		} else if isPrefix && len(buf) >= maxBytes {
			onLine(string(buf))
			buf = buf[:0]
			for isPrefix && err == nil {
				if ctx.Err() != nil {
					return
				}
				_, isPrefix, err = br.ReadLine()
			}
		}

		if err != nil {
			if len(buf) > 0 {
				onLine(string(buf))
			}
			return
		}
	}
}

func parseDockerLogTimestamp(raw string) (string, time.Time) {
	if head, rest, ok := strings.Cut(raw, " "); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, head); err == nil {
			return rest, parsed.UTC()
		}
	}
	return raw, time.Now().UTC()
}

func truncateBoundedLogLine(line string, maxBytes int) string {
	trimmed := strings.TrimRight(line, "\r\n")
	if maxBytes <= 0 || len(trimmed) <= maxBytes {
		return trimmed
	}
	if strings.HasSuffix(trimmed, logTruncatedSuffix) && maxBytes > len(logTruncatedSuffix) {
		bodyCap := maxBytes - len(logTruncatedSuffix)
		body := strings.TrimSuffix(trimmed, logTruncatedSuffix)
		if len(body) > bodyCap {
			body = body[:bodyCap]
		}
		return body + logTruncatedSuffix
	}
	return trimmed[:maxBytes]
}

func (r *DockerRuntime) emitEvent(ctx context.Context, ev Event) {
	if r.logger != nil {
		attrs := []any{
			slog.String("event", ev.EventType),
			slog.String("execution_id", ev.ExecutionID),
			slog.String("worker_id", ev.WorkerID),
			slog.String("container_id", ev.ContainerID),
		}
		if ev.ImageDigest != "" {
			attrs = append(attrs, slog.String("image_digest", ev.ImageDigest))
		}
		if ev.ExitCode != nil {
			attrs = append(attrs, slog.Int("exit_code", *ev.ExitCode))
		}
		if ev.DurationMS > 0 {
			attrs = append(attrs, slog.Int64("duration_ms", ev.DurationMS))
		}
		if ev.FailureClassification != "" {
			attrs = append(attrs, slog.String("failure_classification", ev.FailureClassification))
		}
		if ev.Error != "" {
			attrs = append(attrs, slog.String("error", ev.Error))
		}
		r.logger.Info("docker_runtime_event", attrs...)
	}
	if r.observer != nil {
		r.observer.RecordRuntimeEvent(ctx, ev)
	}
}
