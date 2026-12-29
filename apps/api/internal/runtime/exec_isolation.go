package runtime

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/api/types/network"
)

const (
	// DefaultEgressProxyPort is the internal HTTP/CONNECT proxy port inside sentriq-exec-* bridges.
	DefaultEgressProxyPort = 3128
)

var (
	execUUIDRegex    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	execNetworkAlloc sync.Mutex
)

// ExecNetworkName builds the deterministic isolated Docker bridge name for (executionID, attemptNumber).
func ExecNetworkName(executionID string, attemptNumber int) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(executionID))
	if !execUUIDRegex.MatchString(norm) {
		return "", fmt.Errorf("%w: invalid execution_id %q for isolated network", ErrValidation, executionID)
	}
	if attemptNumber != 1 && attemptNumber != 2 {
		return "", fmt.Errorf("%w: attempt_number must be 1 or 2", ErrValidation)
	}
	compact := strings.ReplaceAll(norm, "-", "")
	return fmt.Sprintf("%s%s-a%d", ExecNetworkNamePrefix, compact, attemptNumber), nil
}

// ValidateProxyContainerSpec validates hardened per-execution egress proxy configuration.
func ValidateProxyContainerSpec(spec ProxyContainerSpec) (ImageRef, error) {
	imgRef, err := ParsePinnedImage(spec.Image)
	if err != nil {
		return ImageRef{}, err
	}
	expectedNet, err := ExecNetworkName(spec.ExecutionID, spec.AttemptNumber)
	if err != nil {
		return ImageRef{}, err
	}
	if strings.TrimSpace(spec.ExecNetwork.Name) != expectedNet || !IsAllowedExecNetworkName(spec.ExecNetwork.Name) {
		return ImageRef{}, fmt.Errorf("%w: proxy exec network %q does not match %q", ErrSecurityPolicyViolation, spec.ExecNetwork.Name, expectedNet)
	}
	subnet, err := netip.ParsePrefix(strings.TrimSpace(spec.ExecNetwork.Subnet))
	if err != nil {
		return ImageRef{}, fmt.Errorf("%w: invalid exec network subnet %q", ErrValidation, spec.ExecNetwork.Subnet)
	}
	proxyIP, err := netip.ParseAddr(strings.TrimSpace(spec.ExecNetwork.ProxyIP))
	if err != nil || !subnet.Contains(proxyIP) || !proxyIP.Is4() {
		return ImageRef{}, fmt.Errorf("%w: invalid proxy IP %q for subnet %s", ErrSecurityPolicyViolation, spec.ExecNetwork.ProxyIP, subnet.String())
	}
	oct := proxyIP.As4()
	if oct[3] == 0 || oct[3] == 1 {
		return ImageRef{}, fmt.Errorf("%w: proxy IP %q cannot be network or gateway address", ErrSecurityPolicyViolation, spec.ExecNetwork.ProxyIP)
	}

	userSpec := strings.TrimSpace(spec.User)
	if userSpec == "" {
		userSpec = DefaultNonRootUser
	}
	m := numericUIDGIDRegex.FindStringSubmatch(userSpec)
	if len(m) != 3 || m[1] == "0" || m[2] == "0" {
		return ImageRef{}, fmt.Errorf("%w: non-root numeric UID:GID user is required for egress proxy (got %q)", ErrSecurityPolicyViolation, spec.User)
	}

	cleanSockDir := filepath.Clean(strings.TrimSpace(spec.SocketHostDir))
	if cleanSockDir == "" || !filepath.IsAbs(cleanSockDir) || strings.Contains(spec.SocketHostDir, "..") || isForbiddenHostSource(cleanSockDir) {
		return ImageRef{}, fmt.Errorf("%w: unsafe proxy socket host directory %q", ErrSecurityPolicyViolation, spec.SocketHostDir)
	}
	if strings.TrimSpace(spec.AdminToken) == "" || strings.TrimSpace(spec.HMACSecret) == "" {
		return ImageRef{}, fmt.Errorf("%w: proxy AdminToken and HMACSecret must not be empty", ErrValidation)
	}
	return imgRef, nil
}

// CreateIsolatedExecNetwork creates an ephemeral Docker bridge network with Internal=true
// dedicated exclusively to one execution attempt so concurrent workers cannot discover or connect to siblings.
func (r *DockerRuntime) CreateIsolatedExecNetwork(ctx context.Context, executionID string, attemptNumber int) (ExecNetwork, error) {
	if r.cli == nil {
		return ExecNetwork{}, ErrRuntimeUnavailable
	}
	netName, err := ExecNetworkName(executionID, attemptNumber)
	if err != nil {
		return ExecNetwork{}, err
	}
	netLabels, err := BuildNetworkLabels(executionID, attemptNumber, r.ownerDBScope, r.ownerInstanceID)
	if err != nil {
		return ExecNetwork{}, fmt.Errorf("%w: %v", ErrSecurityPolicyViolation, err)
	}

	execNetworkAlloc.Lock()
	defer execNetworkAlloc.Unlock()

	// Reuse only if already created with matching ownership scope and isolated internal bridge invariants.
	if existing, inspectErr := r.cli.NetworkInspect(ctx, netName, network.InspectOptions{}); inspectErr == nil {
		if err := ValidateOwnedNetworkLabelsForScope(existing.Labels, r.ownerDBScope); err != nil {
			return ExecNetwork{}, fmt.Errorf("%w: existing network %q belongs to another scope or lacks ownership labels", ErrContainerNotOwned, netName)
		}
		if !existing.Internal || !strings.EqualFold(existing.Driver, "bridge") || len(existing.IPAM.Config) == 0 {
			return ExecNetwork{}, fmt.Errorf("%w: existing network %q is not an isolated internal bridge", ErrSecurityPolicyViolation, netName)
		}
		prefix, pErr := netip.ParsePrefix(existing.IPAM.Config[0].Subnet)
		if pErr != nil {
			return ExecNetwork{}, fmt.Errorf("%w: invalid existing subnet on %q", ErrRuntimeUnavailable, netName)
		}
		oct := prefix.Addr().As4()
		return ExecNetwork{
			Name:    netName,
			Subnet:  prefix.String(),
			Gateway: fmt.Sprintf("%d.%d.%d.1", oct[0], oct[1], oct[2]),
			ProxyIP: fmt.Sprintf("%d.%d.%d.2", oct[0], oct[1], oct[2]),
		}, nil
	}

	existingNets, err := r.cli.NetworkList(ctx, network.ListOptions{})
	if err != nil {
		return ExecNetwork{}, fmt.Errorf("%w: list docker networks: %v", ErrRuntimeUnavailable, err)
	}
	usedSubnets := make([]netip.Prefix, 0, len(existingNets))
	for _, n := range existingNets {
		for _, cfg := range n.IPAM.Config {
			if p, pErr := netip.ParsePrefix(strings.TrimSpace(cfg.Subnet)); pErr == nil {
				usedSubnets = append(usedSubnets, p)
			}
		}
	}

	var lastCreateErr error
	for slot := 1; slot <= 250; slot++ {
		candidateStr := fmt.Sprintf("172.31.%d.0/24", slot)
		candidate, _ := netip.ParsePrefix(candidateStr)
		if overlapsAnyPrefix(candidate, usedSubnets) {
			continue
		}
		gateway := fmt.Sprintf("172.31.%d.1", slot)
		proxyIP := fmt.Sprintf("172.31.%d.2", slot)

		_, createErr := r.cli.NetworkCreate(ctx, netName, network.CreateOptions{
			Driver:   "bridge",
			Internal: true,
			IPAM: &network.IPAM{
				Driver: "default",
				Config: []network.IPAMConfig{{
					Subnet:  candidateStr,
					Gateway: gateway,
				}},
			},
			Labels: netLabels,
		})
		if createErr != nil {
			lastCreateErr = createErr
			if strings.Contains(strings.ToLower(createErr.Error()), "overlap") || strings.Contains(strings.ToLower(createErr.Error()), "in use") {
				usedSubnets = append(usedSubnets, candidate)
				continue
			}
			return ExecNetwork{}, fmt.Errorf("%w: create isolated exec network %q: %v", ErrRuntimeUnavailable, netName, createErr)
		}

		if verifyErr := r.verifyInternalNetwork(ctx, netName); verifyErr != nil {
			_ = r.cli.NetworkRemove(context.Background(), netName)
			return ExecNetwork{}, verifyErr
		}
		return ExecNetwork{
			Name:    netName,
			Subnet:  candidateStr,
			Gateway: gateway,
			ProxyIP: proxyIP,
		}, nil
	}

	return ExecNetwork{}, fmt.Errorf("%w: exhausted isolated exec network subnet pool (last=%v)", ErrRuntimeUnavailable, lastCreateErr)
}

// RemoveIsolatedExecNetwork idempotently removes a SENTRIQ-owned sentriq-exec-* network.
func (r *DockerRuntime) RemoveIsolatedExecNetwork(ctx context.Context, networkName string) error {
	if r.cli == nil {
		return ErrRuntimeUnavailable
	}
	trimmed := strings.TrimSpace(networkName)
	if !IsAllowedExecNetworkName(trimmed) {
		return fmt.Errorf("%w: refusing to remove non-ephemeral network %q", ErrSecurityPolicyViolation, networkName)
	}
	if r.ownerDBScope == "" {
		return fmt.Errorf("%w: runtime owner db_scope is not configured", ErrContainerNotOwned)
	}
	netResp, err := r.cli.NetworkInspect(ctx, trimmed, network.InspectOptions{})
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("%w: inspect network %q: %v", ErrRuntimeUnavailable, trimmed, err)
	}
	if err := ValidateOwnedNetworkLabelsForScope(netResp.Labels, r.ownerDBScope); err != nil {
		return fmt.Errorf("%w: network %q is not owned by this SENTRIQ scope", ErrContainerNotOwned, trimmed)
	}
	if err := r.cli.NetworkRemove(ctx, trimmed); err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("%w: remove isolated network %q: %v", ErrRuntimeUnavailable, trimmed, err)
	}
	return nil
}

// LaunchExecProxyContainer creates and starts a hardened ephemeral Controlled Egress Proxy
// dedicated to one execution attempt, bridging its sentriq-exec-* internal network with lab/egress networks.
func (r *DockerRuntime) LaunchExecProxyContainer(ctx context.Context, spec ProxyContainerSpec) (ContainerHandle, error) {
	if r.cli == nil {
		return ContainerHandle{}, ErrRuntimeUnavailable
	}
	ownerScope, ownerInst, err := r.resolveCreateOwnership(spec.DBScope, spec.InstanceID)
	if err != nil {
		return ContainerHandle{}, err
	}
	proxyLabels, err := BuildProxyLabels(spec.ExecutionID, spec.AttemptNumber, ownerScope, ownerInst)
	if err != nil {
		return ContainerHandle{}, err
	}
	imgRef, err := ValidateProxyContainerSpec(spec)
	if err != nil {
		return ContainerHandle{}, err
	}
	if err := r.verifyInternalNetwork(ctx, spec.ExecNetwork.Name); err != nil {
		return ContainerHandle{}, err
	}
	verifiedImg, err := r.verifyImageDigest(ctx, imgRef)
	if err != nil {
		return ContainerHandle{}, err
	}

	labNet := strings.TrimSpace(spec.LabNetwork)
	if labNet == "" {
		labNet = DefaultLabTargetsNetwork
	}
	extNet := strings.TrimSpace(spec.ExternalNetwork)
	if extNet == "" {
		extNet = DefaultEgressExternalNetwork
	}
	labCIDR := strings.TrimSpace(spec.LabSubnetCIDR)
	if labCIDR == "" {
		labCIDR = "172.29.0.0/24"
	}
	extCIDR := strings.TrimSpace(spec.ExternalSubnetCIDR)
	if extCIDR == "" {
		extCIDR = "172.30.0.0/24"
	}
	port := spec.EgressProxyPort
	if port <= 0 {
		port = DefaultEgressProxyPort
	}
	userSpec := strings.TrimSpace(spec.User)
	if userSpec == "" {
		userSpec = DefaultNonRootUser
	}

	execID := strings.ToLower(strings.TrimSpace(spec.ExecutionID))
	containerName := fmt.Sprintf("sentriq-exec-proxy-%s-a%d", execID, spec.AttemptNumber)
	env := []string{
		fmt.Sprintf("SENTRIQ_EGRESS_LISTEN_ADDR=%s:%d", spec.ExecNetwork.ProxyIP, port),
		"SENTRIQ_EGRESS_ADMIN_SOCKET=/run/sentriq/proxy/admin.sock",
		"SENTRIQ_EGRESS_CONTACT_SOCKET=/run/sentriq/proxy/contact.sock",
		"SENTRIQ_EGRESS_ADMIN_TOKEN=" + spec.AdminToken,
		"SENTRIQ_EGRESS_HMAC_SECRET=" + spec.HMACSecret,
		"SENTRIQ_LAB_SUBNET_CIDR=" + labCIDR,
		"SENTRIQ_WORKER_SUBNET_CIDR=" + spec.ExecNetwork.Subnet,
		"SENTRIQ_EGRESS_EXTERNAL_SUBNET_CIDR=" + extCIDR,
	}

	pids := int64(64)
	memBytes := int64(128 * 1024 * 1024)
	nanoCPUs := int64(500_000_000)
	stopSecs := 5

	cfg := &container.Config{
		Image:       verifiedImg.ref,
		Env:         env,
		WorkingDir:  "/",
		User:        userSpec,
		StopTimeout: &stopSecs,
		Labels:      proxyLabels,
	}
	hostCfg := &container.HostConfig{
		Privileged:     false,
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		AutoRemove:     false,
		NetworkMode:    container.NetworkMode(spec.ExecNetwork.Name),
		Mounts: []mount.Mount{{
			Type:     mount.TypeBind,
			Source:   filepath.Clean(spec.SocketHostDir),
			Target:   "/run/sentriq/proxy",
			ReadOnly: false,
		}},
		LogConfig: container.LogConfig{
			Type:   "json-file",
			Config: map[string]string{"max-size": "10m", "max-file": "2"},
		},
		Resources: container.Resources{
			NanoCPUs:   nanoCPUs,
			Memory:     memBytes,
			MemorySwap: memBytes,
			PidsLimit:  &pids,
		},
	}
	netCfg := &network.NetworkingConfig{
		EndpointsConfig: map[string]*network.EndpointSettings{
			spec.ExecNetwork.Name: {
				IPAMConfig: &network.EndpointIPAMConfig{
					IPv4Address: spec.ExecNetwork.ProxyIP,
				},
			},
		},
	}

	created, err := r.cli.ContainerCreate(ctx, cfg, hostCfg, netCfg, nil, containerName)
	if err != nil {
		return ContainerHandle{}, fmt.Errorf("%w: create egress proxy container: %v", ErrContainerCreateFailed, err)
	}
	cleanupOnErr := func() {
		_ = r.cli.ContainerRemove(context.Background(), created.ID, container.RemoveOptions{Force: true})
	}
	if err := r.verifyCreatedContainerImage(ctx, created.ID, verifiedImg, imgRef); err != nil {
		cleanupOnErr()
		return ContainerHandle{}, err
	}
	if err := r.cli.NetworkConnect(ctx, labNet, created.ID, nil); err != nil {
		cleanupOnErr()
		return ContainerHandle{}, fmt.Errorf("%w: connect proxy to lab network %s: %v", ErrContainerCreateFailed, labNet, err)
	}
	if err := r.cli.NetworkConnect(ctx, extNet, created.ID, nil); err != nil {
		cleanupOnErr()
		return ContainerHandle{}, fmt.Errorf("%w: connect proxy to egress external network %s: %v", ErrContainerCreateFailed, extNet, err)
	}
	if err := r.cli.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {
		cleanupOnErr()
		return ContainerHandle{}, fmt.Errorf("%w: start egress proxy container: %v", ErrContainerStartFailed, err)
	}

	return ContainerHandle{
		ID:          created.ID,
		Name:        containerName,
		ImageDigest: "sha256:" + imgRef.Digest,
		CreatedAt:   r.nowFn(),
	}, nil
}

// ListManagedContainers lists only containers (running and stopped) matching this runtime's
// opaque database ownership scope. Containers missing valid ownership labels or belonging to
// another database scope are strictly excluded (fail-closed).
func (r *DockerRuntime) ListManagedContainers(ctx context.Context) ([]ManagedContainerInfo, error) {
	if r.cli == nil {
		return nil, ErrRuntimeUnavailable
	}
	ownerScope, err := ValidateDBScope(r.ownerDBScope)
	if err != nil {
		return nil, ErrContainerNotOwned
	}
	items, err := r.cli.ContainerList(ctx, container.ListOptions{
		All: true,
		Filters: filters.NewArgs(
			filters.Arg("label", LabelManaged+"="+LabelManagedValue),
			filters.Arg("label", LabelDBScope+"="+ownerScope),
		),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: list managed containers: %v", ErrRuntimeUnavailable, err)
	}
	out := make([]ManagedContainerInfo, 0, len(items))
	for _, item := range items {
		// Defense-in-depth: re-verify all ownership invariants in Go before returning.
		if err := ValidateOwnedLabelsForScope(item.Labels, ownerScope); err != nil {
			continue
		}
		name := ""
		if len(item.Names) > 0 {
			name = strings.TrimPrefix(item.Names[0], "/")
		}
		attempt, _ := strconv.Atoi(strings.TrimSpace(item.Labels[LabelAttemptNumber]))
		out = append(out, ManagedContainerInfo{
			ID:            item.ID,
			Name:          name,
			ExecutionID:   item.Labels[LabelExecutionID],
			Component:     item.Labels[LabelComponent],
			AttemptNumber: attempt,
			DBScope:       strings.ToLower(strings.TrimSpace(item.Labels[LabelDBScope])),
			InstanceID:    strings.TrimSpace(item.Labels[LabelInstanceID]),
			Labels:        copyStringMap(item.Labels),
			Running:       strings.EqualFold(item.State, "running"),
		})
	}
	return out, nil
}

// ListExecNetworks lists only active ephemeral sentriq-exec-* bridge networks matching this runtime's
// opaque database ownership scope. Legacy or foreign networks are strictly excluded (fail-closed).
func (r *DockerRuntime) ListExecNetworks(ctx context.Context) ([]string, error) {
	if r.cli == nil {
		return nil, ErrRuntimeUnavailable
	}
	ownerScope, err := ValidateDBScope(r.ownerDBScope)
	if err != nil {
		return nil, ErrContainerNotOwned
	}
	nets, err := r.cli.NetworkList(ctx, network.ListOptions{
		Filters: filters.NewArgs(
			filters.Arg("label", LabelManaged+"="+LabelManagedValue),
			filters.Arg("label", LabelDBScope+"="+ownerScope),
		),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: list isolated exec networks: %v", ErrRuntimeUnavailable, err)
	}
	out := make([]string, 0, len(nets))
	for _, n := range nets {
		if !IsAllowedExecNetworkName(n.Name) {
			continue
		}
		if err := ValidateOwnedNetworkLabelsForScope(n.Labels, ownerScope); err != nil {
			continue
		}
		out = append(out, n.Name)
	}
	return out, nil
}

func overlapsAnyPrefix(candidate netip.Prefix, used []netip.Prefix) bool {
	for _, p := range used {
		if candidate.Overlaps(p) {
			return true
		}
	}
	return false
}
