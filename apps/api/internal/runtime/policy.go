package runtime

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultWorkerInternalNetwork is the isolated internal Docker bridge created in E0-T04.
	DefaultWorkerInternalNetwork = "sentriq-worker-internal"
	// DefaultLabTargetsNetwork is the bridge network dedicated to Authorized Lab Targets.
	DefaultLabTargetsNetwork = "sentriq-lab-targets"
	// DefaultEgressExternalNetwork is the outbound bridge used only by Egress Proxy containers.
	DefaultEgressExternalNetwork = "sentriq-egress-external"
	// ExecNetworkNamePrefix identifies ephemeral per-execution internal bridge networks.
	ExecNetworkNamePrefix = "sentriq-exec-"
	// NetworkNone disables container networking completely (e.g., ADR-013 PDF renderer).
	NetworkNone = "none"

	// DefaultNonRootUser is the mandatory unprivileged UID:GID inside SENTRIQ worker containers.
	DefaultNonRootUser = "10001:10001"
)

// Conservative default resource limits applied when fields are omitted.
const (
	DefaultCPUCores         = 1.0
	DefaultMemoryMB         = 1024
	DefaultPidsLimit        = 256
	DefaultTmpfsSizeMB      = 256
	DefaultExecutionTimeout = 600 * time.Second
	DefaultStopTimeout      = 10 * time.Second
	DefaultLogMaxSize       = "10m"
	DefaultLogMaxFiles      = 3
)

// Hard server-side ceiling bounds that job specifications can never exceed.
const (
	MaxServerCPUCores      = 2.0
	MaxServerMemoryMB      = 3584 // 3.5 GiB (OWASP ZAP ceiling per security-architecture.md)
	MaxServerPidsLimit     = 512
	MaxServerTmpfsSizeMB   = 1024
	MaxServerShmSizeMB     = 1024
	MinExecutionTimeout    = 30 * time.Second
	MaxExecutionTimeout    = 3600 * time.Second
	MinStopTimeout         = 1 * time.Second
	MaxStopTimeout         = 60 * time.Second
	MaxLogMaxSizeBytes     = 50 * 1024 * 1024
	MaxLogMaxFiles         = 10
	maxContainerNameLength = 128
)

var (
	sha256HexRegex       = regexp.MustCompile(`^[a-f0-9]{64}$`)
	numericUIDGIDRegex   = regexp.MustCompile(`^([0-9]+):([0-9]+)$`)
	containerNameRegex   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	logSizeRegex         = regexp.MustCompile(`^([1-9][0-9]*)([kmgKMG]?)$`)
	imageTagRegex        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	execNetworkNameRegex = regexp.MustCompile(`^sentriq-exec-[a-f0-9]{8,36}-a[12]$`)
)

// IsAllowedExecNetworkName reports whether name matches SENTRIQ's ephemeral per-execution network format.
func IsAllowedExecNetworkName(name string) bool {
	return execNetworkNameRegex.MatchString(strings.TrimSpace(name))
}

// ServerMaxResourcePolicy returns the unbypassable server-side maximum resource ceiling.
func ServerMaxResourcePolicy() ResourcePolicy {
	return ResourcePolicy{
		CPUCores:         MaxServerCPUCores,
		MemoryMB:         MaxServerMemoryMB,
		PidsLimit:        MaxServerPidsLimit,
		TmpfsSizeMB:      MaxServerTmpfsSizeMB,
		ShmSizeMB:        MaxServerShmSizeMB,
		ExecutionTimeout: MaxExecutionTimeout,
		StopTimeout:      MaxStopTimeout,
		LogMaxSize:       "50m",
		LogMaxFiles:      MaxLogMaxFiles,
	}
}

// DefaultResourcePolicy returns conservative defaults for hardened worker containers.
func DefaultResourcePolicy() ResourcePolicy {
	return ResourcePolicy{
		CPUCores:         DefaultCPUCores,
		MemoryMB:         DefaultMemoryMB,
		PidsLimit:        DefaultPidsLimit,
		TmpfsSizeMB:      DefaultTmpfsSizeMB,
		ShmSizeMB:        0,
		ExecutionTimeout: DefaultExecutionTimeout,
		StopTimeout:      DefaultStopTimeout,
		LogMaxSize:       DefaultLogMaxSize,
		LogMaxFiles:      DefaultLogMaxFiles,
	}
}

// PresetResourcePolicy returns the documented resource profile for a SENTRIQ worker type.
func PresetResourcePolicy(workerType string) (ResourcePolicy, error) {
	base := DefaultResourcePolicy()
	switch strings.TrimSpace(workerType) {
	case "playwright":
		base.CPUCores = 2.0
		base.MemoryMB = 2048
		base.PidsLimit = 256
		base.TmpfsSizeMB = 256
		base.ShmSizeMB = 1024
	case "zap":
		base.CPUCores = 2.0
		base.MemoryMB = 3584
		base.PidsLimit = 256
		base.TmpfsSizeMB = 512
	case "nuclei":
		base.CPUCores = 2.0
		base.MemoryMB = 1024
		base.PidsLimit = 256
		base.TmpfsSizeMB = 256
	case "source_audit":
		base.CPUCores = 2.0
		base.MemoryMB = 1536
		base.PidsLimit = 256
		base.TmpfsSizeMB = 512
	case "pdf_renderer":
		base.CPUCores = 1.0
		base.MemoryMB = 1024
		base.PidsLimit = 256
		base.TmpfsSizeMB = 256
	case "exploitation":
		base.CPUCores = 1.0
		base.MemoryMB = 512
		base.PidsLimit = 128
		base.TmpfsSizeMB = 64
		base.ExecutionTimeout = 2 * time.Minute
	default:
		return ResourcePolicy{}, fmt.Errorf("%w: unknown worker_type %q", ErrValidation, workerType)
	}
	return ValidateResourcePolicy(base, ServerMaxResourcePolicy())
}

// DefaultSecurityConfig returns the mandatory hardened baseline SecurityConfig for networkName.
func DefaultSecurityConfig(networkName string) SecurityConfig {
	netName := strings.TrimSpace(networkName)
	if netName == "" {
		netName = DefaultWorkerInternalNetwork
	}
	var dns []string
	var dnsSearch []string
	if netName != NetworkNone {
		// Disable Docker embedded DNS (127.0.0.11 -> host 127.0.0.53) so workers cannot bypass proxy DNS.
		dns = []string{"127.0.0.1"}
		dnsSearch = []string{"."}
	}
	return SecurityConfig{
		User:            DefaultNonRootUser,
		Privileged:      false,
		ReadOnlyRootfs:  true,
		CapDrop:         []string{"ALL"},
		CapAdd:          nil,
		NoNewPrivileges: true,
		NetworkMode:     netName,
		PidMode:         "",
		IpcMode:         "",
		UTSMode:         "",
		UsernsMode:      "",
		AutoRemove:      false,
		DNS:             dns,
		DNSSearch:       dnsSearch,
	}
}

// ParsePinnedImage parses an image reference and rejects any tag-only/mutable reference lacking @sha256:.
func ParsePinnedImage(raw string) (ImageRef, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n?#\\") {
		return ImageRef{}, fmt.Errorf("%w: image reference must be non-empty without whitespace or query characters", ErrValidation)
	}
	if strings.Count(trimmed, "@") != 1 {
		if !strings.Contains(trimmed, "@") {
			return ImageRef{}, fmt.Errorf("%w: worker image %q must be pinned with an immutable @sha256:<digest>", ErrSecurityPolicyViolation, raw)
		}
		return ImageRef{}, fmt.Errorf("%w: invalid multiple '@' separators in image %q", ErrValidation, raw)
	}
	atIdx := strings.Index(trimmed, "@")
	if atIdx <= 0 {
		return ImageRef{}, fmt.Errorf("%w: worker image %q must be pinned with an immutable @sha256:<digest>", ErrSecurityPolicyViolation, raw)
	}
	repoPart := trimmed[:atIdx]
	digestPart := trimmed[atIdx+1:]
	if !strings.HasPrefix(digestPart, "sha256:") {
		return ImageRef{}, fmt.Errorf("%w: worker image %q must use sha256 digest pinning", ErrSecurityPolicyViolation, raw)
	}
	hexDigest := strings.ToLower(strings.TrimPrefix(digestPart, "sha256:"))
	if !sha256HexRegex.MatchString(hexDigest) {
		return ImageRef{}, fmt.Errorf("%w: invalid sha256 digest in image %q", ErrValidation, raw)
	}

	repo, tag, err := splitRepoAndTag(repoPart)
	if err != nil {
		return ImageRef{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if repo == "" || strings.Contains(repo, "..") || strings.HasPrefix(repo, "/") || strings.HasSuffix(repo, "/") {
		return ImageRef{}, fmt.Errorf("%w: invalid image repository in %q", ErrValidation, raw)
	}
	if strings.ToLower(repo) != repo {
		return ImageRef{}, fmt.Errorf("%w: image repository %q must be lowercase", ErrValidation, repo)
	}
	return ImageRef{
		Raw:                  trimmed,
		Repository:           repo,
		NormalizedRepository: NormalizeImageRepository(repo),
		Tag:                  tag,
		Digest:               hexDigest,
	}, nil
}

func splitRepoAndTag(repoPart string) (string, string, error) {
	lastSlash := strings.LastIndex(repoPart, "/")
	lastColon := strings.LastIndex(repoPart, ":")
	if lastColon > lastSlash {
		repo := repoPart[:lastColon]
		tag := repoPart[lastColon+1:]
		if tag == "" || !imageTagRegex.MatchString(tag) {
			return "", "", fmt.Errorf("invalid image tag %q", tag)
		}
		// Reject extra colons in the name segment (e.g. repo:t1:t2).
		nameSeg := repo
		if lastSlash >= 0 {
			nameSeg = repo[lastSlash+1:]
		}
		if strings.Contains(nameSeg, ":") {
			return "", "", fmt.Errorf("invalid colon in repository name %q", repo)
		}
		return repo, tag, nil
	}
	return repoPart, "", nil
}

// NormalizeImageRepository normalizes Docker Hub short names and legacy aliases
// (e.g. "alpine" -> "docker.io/library/alpine", "org/app" -> "docker.io/org/app",
// "index.docker.io/library/alpine" -> "docker.io/library/alpine").
func NormalizeImageRepository(repo string) string {
	trimmed := strings.ToLower(strings.TrimSpace(repo))
	if trimmed == "" {
		return ""
	}
	slashIdx := strings.Index(trimmed, "/")
	if slashIdx < 0 {
		return "docker.io/library/" + trimmed
	}
	first := trimmed[:slashIdx]
	rest := trimmed[slashIdx+1:]
	if first == "index.docker.io" || first == "registry-1.docker.io" || first == "docker.io" {
		if !strings.Contains(rest, "/") {
			return "docker.io/library/" + rest
		}
		return "docker.io/" + rest
	}
	// Docker treats the first path segment as a registry host only if it contains '.' or ':' or equals "localhost".
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return first + "/" + rest
	}
	return "docker.io/" + trimmed
}

// DockerDaemonSettings represents the inputs used to validate Docker Engine connectivity.
type DockerDaemonSettings struct {
	DockerHost string
	TLSVerify  bool
	CertPath   string
	Production bool
}

// ResolvedDockerDaemonConfig captures the validated, non-bypassable Docker Engine transport settings.
type ResolvedDockerDaemonConfig struct {
	Host       string
	Scheme     string
	TLSVerify  bool
	CertPath   string
	CACertFile string
	CertFile   string
	KeyFile    string
	Production bool
}

// ResolveAndValidateDockerDaemonConfig validates Docker daemon connectivity settings fail-closed,
// checking both SENTRIQ_* and standard DOCKER_* env vars so unvalidated client.FromEnv overrides
// cannot silently downgrade transport security.
func ResolveAndValidateDockerDaemonConfig(in DockerDaemonSettings, getenv func(string) string) (ResolvedDockerDaemonConfig, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	sentriqHost := strings.TrimSpace(getenv("SENTRIQ_DOCKER_HOST"))
	envDockerHost := strings.TrimSpace(getenv("DOCKER_HOST"))

	if in.Production && sentriqHost != "" && envDockerHost != "" && !strings.EqualFold(sentriqHost, envDockerHost) {
		return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: conflicting SENTRIQ_DOCKER_HOST and DOCKER_HOST in production", ErrSecurityPolicyViolation)
	}
	if in.Production && strings.TrimSpace(in.DockerHost) == "" && sentriqHost == "" && envDockerHost != "" {
		return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: unvalidated DOCKER_HOST env fallback is prohibited in production; set SENTRIQ_DOCKER_HOST explicitly", ErrSecurityPolicyViolation)
	}

	host := strings.TrimSpace(in.DockerHost)
	if host == "" {
		host = sentriqHost
	}
	if host == "" {
		host = envDockerHost
	}
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}

	tlsVerify := in.TLSVerify
	if rawTLS := strings.TrimSpace(getenv("SENTRIQ_DOCKER_TLS_VERIFY")); rawTLS != "" {
		parsed, err := strconv.ParseBool(rawTLS)
		if err != nil {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: invalid SENTRIQ_DOCKER_TLS_VERIFY %q", ErrValidation, rawTLS)
		}
		if !in.TLSVerify {
			tlsVerify = parsed
		} else if !parsed {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: SENTRIQ_DOCKER_TLS_VERIFY=false conflicts with enabled TLS verification", ErrSecurityPolicyViolation)
		}
	} else if !tlsVerify && strings.TrimSpace(getenv("DOCKER_TLS_VERIFY")) == "1" {
		tlsVerify = true
	}

	certPath := strings.TrimSpace(in.CertPath)
	if certPath == "" {
		certPath = strings.TrimSpace(getenv("SENTRIQ_DOCKER_CERT_PATH"))
	}
	if certPath == "" && !in.Production {
		certPath = strings.TrimSpace(getenv("DOCKER_CERT_PATH"))
	} else if certPath == "" && in.Production {
		// In production, if DOCKER_CERT_PATH is set without SENTRIQ_DOCKER_CERT_PATH, only ignore/reject unvalidated env.
		if strings.TrimSpace(getenv("DOCKER_CERT_PATH")) != "" {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: set SENTRIQ_DOCKER_CERT_PATH explicitly instead of DOCKER_CERT_PATH in production", ErrSecurityPolicyViolation)
		}
	}

	u, err := url.Parse(host)
	if err != nil || u.Scheme == "" {
		return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: invalid DockerHost %q", ErrSecurityPolicyViolation, host)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: DockerHost %q must not contain userinfo, query, or fragment", ErrSecurityPolicyViolation, host)
	}

	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "unix":
		if u.Host != "" || u.Path == "" || !filepath.IsAbs(u.Path) || strings.Contains(u.Path, "..") {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: unix DockerHost %q must specify a clean absolute socket path", ErrSecurityPolicyViolation, host)
		}
	case "tcp":
		if strings.TrimSpace(u.Host) == "" {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: tcp DockerHost %q must include host and port", ErrSecurityPolicyViolation, host)
		}
		h, p, splitErr := net.SplitHostPort(u.Host)
		if splitErr != nil || strings.TrimSpace(h) == "" || strings.TrimSpace(p) == "" {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: tcp DockerHost %q must specify explicit host:port", ErrSecurityPolicyViolation, host)
		}
		if portNum, pErr := strconv.Atoi(p); pErr != nil || portNum < 1 || portNum > 65535 {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: tcp DockerHost %q has invalid port", ErrSecurityPolicyViolation, host)
		}
		if in.Production && (h == "0.0.0.0" || h == "::") {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: tcp DockerHost %q wildcard address prohibited in production", ErrSecurityPolicyViolation, host)
		}
		if !tlsVerify {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: tcp:// DockerHost requires TLS verification (TLSVerify=true)", ErrSecurityPolicyViolation)
		}
	default:
		// Explicitly reject http://, https://, ssh://, fd://, npipe://, or unknown schemes.
		return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: DockerHost scheme %q is prohibited; allowed schemes: unix://, tcp:// (with mTLS)", ErrSecurityPolicyViolation, scheme)
	}

	resolved := ResolvedDockerDaemonConfig{
		Host:       host,
		Scheme:     scheme,
		TLSVerify:  tlsVerify,
		CertPath:   certPath,
		Production: in.Production,
	}

	if scheme == "tcp" || tlsVerify {
		if certPath == "" || strings.Contains(certPath, "..") || !filepath.IsAbs(certPath) {
			return ResolvedDockerDaemonConfig{}, fmt.Errorf("%w: Docker TLS requires an absolute certificate directory path (SENTRIQ_DOCKER_CERT_PATH)", ErrSecurityPolicyViolation)
		}
		caFile := filepath.Join(certPath, "ca.pem")
		certFile := filepath.Join(certPath, "cert.pem")
		keyFile := filepath.Join(certPath, "key.pem")
		if err := validateDockerTLSMaterial(caFile, certFile, keyFile); err != nil {
			return ResolvedDockerDaemonConfig{}, err
		}
		resolved.CACertFile = caFile
		resolved.CertFile = certFile
		resolved.KeyFile = keyFile
	}

	return resolved, nil
}

func validateDockerTLSMaterial(caFile, certFile, keyFile string) error {
	for _, p := range []string{caFile, certFile, keyFile} {
		st, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("%w: missing Docker TLS file %q: %v", ErrSecurityPolicyViolation, filepath.Base(p), err)
		}
		if st.IsDir() {
			return fmt.Errorf("%w: Docker TLS file %q must be a regular file", ErrSecurityPolicyViolation, filepath.Base(p))
		}
	}
	caPEM, err := os.ReadFile(caFile) // #nosec G304 -- path is validated absolute cert dir + fixed filename ca.pem
	if err != nil {
		return fmt.Errorf("%w: read Docker CA cert: %v", ErrSecurityPolicyViolation, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("%w: Docker ca.pem contains no valid CA certificates", ErrSecurityPolicyViolation)
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return fmt.Errorf("%w: invalid Docker client TLS cert/key pair: %v", ErrSecurityPolicyViolation, err)
	}
	return nil
}

// ValidateResourcePolicy normalizes defaults and rejects limits exceeding maxCap or server ceilings.
func ValidateResourcePolicy(in, maxCap ResourcePolicy) (ResourcePolicy, error) {
	hardCap := ServerMaxResourcePolicy()
	effectiveCap := hardCap
	if maxCap.CPUCores > 0 && maxCap.CPUCores < effectiveCap.CPUCores {
		effectiveCap.CPUCores = maxCap.CPUCores
	}
	if maxCap.MemoryMB > 0 && maxCap.MemoryMB < effectiveCap.MemoryMB {
		effectiveCap.MemoryMB = maxCap.MemoryMB
	}
	if maxCap.PidsLimit > 0 && maxCap.PidsLimit < effectiveCap.PidsLimit {
		effectiveCap.PidsLimit = maxCap.PidsLimit
	}
	if maxCap.TmpfsSizeMB > 0 && maxCap.TmpfsSizeMB < effectiveCap.TmpfsSizeMB {
		effectiveCap.TmpfsSizeMB = maxCap.TmpfsSizeMB
	}
	if maxCap.ShmSizeMB > 0 && maxCap.ShmSizeMB < effectiveCap.ShmSizeMB {
		effectiveCap.ShmSizeMB = maxCap.ShmSizeMB
	}
	if maxCap.ExecutionTimeout > 0 && maxCap.ExecutionTimeout < effectiveCap.ExecutionTimeout {
		effectiveCap.ExecutionTimeout = maxCap.ExecutionTimeout
	}
	if maxCap.StopTimeout > 0 && maxCap.StopTimeout < effectiveCap.StopTimeout {
		effectiveCap.StopTimeout = maxCap.StopTimeout
	}
	if maxCap.LogMaxFiles > 0 && maxCap.LogMaxFiles < effectiveCap.LogMaxFiles {
		effectiveCap.LogMaxFiles = maxCap.LogMaxFiles
	}

	out := DefaultResourcePolicy()
	if in.CPUCores < 0 || in.MemoryMB < 0 || in.PidsLimit < 0 || in.TmpfsSizeMB < 0 || in.ShmSizeMB < 0 ||
		in.ExecutionTimeout < 0 || in.StopTimeout < 0 || in.LogMaxFiles < 0 {
		return ResourcePolicy{}, fmt.Errorf("%w: resource limits must not be negative", ErrResourcePolicyExceeded)
	}
	if in.CPUCores > 0 {
		out.CPUCores = in.CPUCores
	}
	if in.MemoryMB > 0 {
		out.MemoryMB = in.MemoryMB
	}
	if in.PidsLimit > 0 {
		out.PidsLimit = in.PidsLimit
	}
	if in.TmpfsSizeMB > 0 {
		out.TmpfsSizeMB = in.TmpfsSizeMB
	}
	if in.ShmSizeMB > 0 {
		out.ShmSizeMB = in.ShmSizeMB
	}
	if in.ExecutionTimeout > 0 {
		out.ExecutionTimeout = in.ExecutionTimeout
	}
	if in.StopTimeout > 0 {
		out.StopTimeout = in.StopTimeout
	}
	if strings.TrimSpace(in.LogMaxSize) != "" {
		out.LogMaxSize = strings.TrimSpace(in.LogMaxSize)
	}
	if in.LogMaxFiles > 0 {
		out.LogMaxFiles = in.LogMaxFiles
	}

	if out.CPUCores <= 0 || out.CPUCores > effectiveCap.CPUCores {
		return ResourcePolicy{}, fmt.Errorf("%w: cpu_cores %.2f exceeds allowed range (0..%.2f]", ErrResourcePolicyExceeded, out.CPUCores, effectiveCap.CPUCores)
	}
	if out.MemoryMB < 64 || out.MemoryMB > effectiveCap.MemoryMB {
		return ResourcePolicy{}, fmt.Errorf("%w: memory_mb %d exceeds allowed range [64..%d]", ErrResourcePolicyExceeded, out.MemoryMB, effectiveCap.MemoryMB)
	}
	if out.PidsLimit < 16 || out.PidsLimit > effectiveCap.PidsLimit {
		return ResourcePolicy{}, fmt.Errorf("%w: pids_limit %d exceeds allowed range [16..%d]", ErrResourcePolicyExceeded, out.PidsLimit, effectiveCap.PidsLimit)
	}
	if out.TmpfsSizeMB < 16 || out.TmpfsSizeMB > effectiveCap.TmpfsSizeMB {
		return ResourcePolicy{}, fmt.Errorf("%w: tmpfs_size_mb %d exceeds allowed range [16..%d]", ErrResourcePolicyExceeded, out.TmpfsSizeMB, effectiveCap.TmpfsSizeMB)
	}
	if out.ShmSizeMB > effectiveCap.ShmSizeMB {
		return ResourcePolicy{}, fmt.Errorf("%w: shm_size_mb %d exceeds allowed ceiling %d", ErrResourcePolicyExceeded, out.ShmSizeMB, effectiveCap.ShmSizeMB)
	}
	if out.ExecutionTimeout < MinExecutionTimeout || out.ExecutionTimeout > effectiveCap.ExecutionTimeout {
		return ResourcePolicy{}, fmt.Errorf("%w: execution_timeout %s outside [%s..%s]", ErrResourcePolicyExceeded, out.ExecutionTimeout, MinExecutionTimeout, effectiveCap.ExecutionTimeout)
	}
	if out.StopTimeout < MinStopTimeout || out.StopTimeout > effectiveCap.StopTimeout {
		return ResourcePolicy{}, fmt.Errorf("%w: stop_timeout %s outside [%s..%s]", ErrResourcePolicyExceeded, out.StopTimeout, MinStopTimeout, effectiveCap.StopTimeout)
	}
	logBytes, err := parseLogSizeBytes(out.LogMaxSize)
	if err != nil || logBytes <= 0 || logBytes > MaxLogMaxSizeBytes {
		return ResourcePolicy{}, fmt.Errorf("%w: invalid log_max_size %q (max 50m)", ErrResourcePolicyExceeded, out.LogMaxSize)
	}
	if out.LogMaxFiles < 1 || out.LogMaxFiles > effectiveCap.LogMaxFiles {
		return ResourcePolicy{}, fmt.Errorf("%w: log_max_files %d outside [1..%d]", ErrResourcePolicyExceeded, out.LogMaxFiles, effectiveCap.LogMaxFiles)
	}
	return out, nil
}

func parseLogSizeBytes(raw string) (int64, error) {
	m := logSizeRegex.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 3 {
		return 0, fmt.Errorf("invalid log size")
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid log size number")
	}
	switch strings.ToLower(m[2]) {
	case "":
		return n, nil
	case "k":
		return n * 1024, nil
	case "m":
		return n * 1024 * 1024, nil
	case "g":
		return n * 1024 * 1024 * 1024, nil
	default:
		return 0, fmt.Errorf("unsupported log size unit")
	}
}

// ValidatedSpec captures a container specification that passed all fail-closed security and resource checks.
type ValidatedSpec struct {
	Name       string
	Image      ImageRef
	Command    []string
	Env        []string
	WorkingDir string
	Labels     map[string]string
	Security   SecurityConfig
	Resources  ResourcePolicy
	Mounts     []BindMount
	Tmpfs      []TmpfsMount
}

// ValidateContainerSpec enforces mandatory SENTRIQ container security hardening and resource ceilings.
func ValidateContainerSpec(spec ContainerSpec, allowedInternalNetwork string, serverMax ResourcePolicy) (ValidatedSpec, error) {
	allowedNet := strings.TrimSpace(allowedInternalNetwork)
	if allowedNet == "" {
		allowedNet = DefaultWorkerInternalNetwork
	}
	if isForbiddenNetworkMode(allowedNet) {
		return ValidatedSpec{}, fmt.Errorf("%w: configured internal network %q is unsafe", ErrSecurityPolicyViolation, allowedNet)
	}

	name := strings.TrimSpace(spec.Name)
	if name != "" && (len(name) > maxContainerNameLength || !containerNameRegex.MatchString(name)) {
		return ValidatedSpec{}, fmt.Errorf("%w: invalid container name %q", ErrValidation, spec.Name)
	}

	imgRef, err := ParsePinnedImage(spec.Image)
	if err != nil {
		return ValidatedSpec{}, err
	}

	labels, err := BuildWorkerLabels(spec.Labels)
	if err != nil {
		return ValidatedSpec{}, err
	}

	sec, err := validateSecurityConfig(spec.Security, allowedNet)
	if err != nil {
		return ValidatedSpec{}, err
	}

	res, err := ValidateResourcePolicy(spec.Resources, serverMax)
	if err != nil {
		return ValidatedSpec{}, err
	}

	mounts, err := validateBindMounts(spec.Mounts)
	if err != nil {
		return ValidatedSpec{}, err
	}

	tmpfsMounts, err := validateTmpfsMounts(spec.Tmpfs, res.TmpfsSizeMB)
	if err != nil {
		return ValidatedSpec{}, err
	}

	envList, err := validateContainerEnv(spec.Env)
	if err != nil {
		return ValidatedSpec{}, err
	}

	workDir := strings.TrimSpace(spec.WorkingDir)
	if workDir == "" {
		workDir = "/work"
	} else if !filepath.IsAbs(workDir) || strings.Contains(workDir, "..") {
		return ValidatedSpec{}, fmt.Errorf("%w: working_dir must be an absolute path without traversal", ErrValidation)
	}

	cmdCopy := make([]string, len(spec.Command))
	copy(cmdCopy, spec.Command)

	return ValidatedSpec{
		Name:       name,
		Image:      imgRef,
		Command:    cmdCopy,
		Env:        envList,
		WorkingDir: workDir,
		Labels:     labels,
		Security:   sec,
		Resources:  res,
		Mounts:     mounts,
		Tmpfs:      tmpfsMounts,
	}, nil
}

func validateSecurityConfig(sec SecurityConfig, allowedInternalNet string) (SecurityConfig, error) {
	if sec.Privileged {
		return SecurityConfig{}, fmt.Errorf("%w: privileged containers are strictly prohibited", ErrSecurityPolicyViolation)
	}
	if !sec.ReadOnlyRootfs {
		return SecurityConfig{}, fmt.Errorf("%w: read-only root filesystem is mandatory", ErrSecurityPolicyViolation)
	}
	if !sec.NoNewPrivileges {
		return SecurityConfig{}, fmt.Errorf("%w: no-new-privileges security option is mandatory", ErrSecurityPolicyViolation)
	}
	if sec.AutoRemove {
		return SecurityConfig{}, fmt.Errorf("%w: auto_remove must remain false so control plane controls inspection and cleanup", ErrSecurityPolicyViolation)
	}
	if len(sec.CapAdd) > 0 {
		return SecurityConfig{}, fmt.Errorf("%w: adding Linux capabilities (%v) is prohibited", ErrSecurityPolicyViolation, sec.CapAdd)
	}
	if !hasExactCapDropAll(sec.CapDrop) {
		return SecurityConfig{}, fmt.Errorf("%w: CapDrop must contain ALL", ErrSecurityPolicyViolation)
	}

	userSpec := strings.TrimSpace(sec.User)
	m := numericUIDGIDRegex.FindStringSubmatch(userSpec)
	if len(m) != 3 || m[1] == "0" || m[2] == "0" {
		return SecurityConfig{}, fmt.Errorf("%w: non-root numeric UID:GID user is required (got %q)", ErrSecurityPolicyViolation, sec.User)
	}

	netMode := strings.TrimSpace(sec.NetworkMode)
	if netMode == "" {
		netMode = allowedInternalNet
	}
	if netMode != NetworkNone && netMode != allowedInternalNet && !IsAllowedExecNetworkName(netMode) {
		return SecurityConfig{}, fmt.Errorf("%w: network_mode %q is forbidden; allowed: %q, ephemeral sentriq-exec-*, or %q", ErrSecurityPolicyViolation, netMode, allowedInternalNet, NetworkNone)
	}

	for field, val := range map[string]string{
		"pid_mode":    sec.PidMode,
		"ipc_mode":    sec.IpcMode,
		"uts_mode":    sec.UTSMode,
		"userns_mode": sec.UsernsMode,
	} {
		trimmed := strings.ToLower(strings.TrimSpace(val))
		if trimmed != "" && trimmed != "private" {
			return SecurityConfig{}, fmt.Errorf("%w: shared/custom %s (%q) is prohibited", ErrSecurityPolicyViolation, field, val)
		}
	}

	dnsServers, err := validateContainerDNS(sec.DNS, netMode)
	if err != nil {
		return SecurityConfig{}, err
	}
	dnsSearch, err := validateContainerDNSSearch(sec.DNSSearch, netMode)
	if err != nil {
		return SecurityConfig{}, err
	}
	extraHosts, err := validateContainerExtraHosts(sec.ExtraHosts)
	if err != nil {
		return SecurityConfig{}, err
	}

	secCopy := sec
	secCopy.User = userSpec
	secCopy.NetworkMode = netMode
	secCopy.CapDrop = []string{"ALL"}
	secCopy.DNS = dnsServers
	secCopy.DNSSearch = dnsSearch
	secCopy.ExtraHosts = extraHosts
	return secCopy, nil
}

func validateContainerDNS(dns []string, netMode string) ([]string, error) {
	if netMode == NetworkNone {
		if len(dns) > 0 {
			return nil, fmt.Errorf("%w: custom DNS is not applicable when network=none", ErrValidation)
		}
		return nil, nil
	}
	if len(dns) == 0 {
		return []string{"127.0.0.1"}, nil
	}
	out := make([]string, 0, len(dns))
	for _, entry := range dns {
		trimmed := strings.TrimSpace(entry)
		// Permit only blackhole loopback DNS (127.0.0.1 / ::1); explicitly reject 127.0.0.11 and external resolvers.
		if trimmed != "127.0.0.1" && trimmed != "::1" {
			return nil, fmt.Errorf("%w: forbidden worker DNS server %q (only blackhole loopback 127.0.0.1 allowed)", ErrSecurityPolicyViolation, entry)
		}
		out = append(out, trimmed)
	}
	return out, nil
}

func validateContainerDNSSearch(search []string, netMode string) ([]string, error) {
	if netMode == NetworkNone {
		return nil, nil
	}
	if len(search) == 0 {
		return []string{"."}, nil
	}
	for _, s := range search {
		trimmed := strings.TrimSpace(s)
		if trimmed != "." {
			return nil, fmt.Errorf("%w: forbidden worker DNS search domain %q", ErrSecurityPolicyViolation, s)
		}
	}
	return []string{"."}, nil
}

func validateContainerExtraHosts(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	legacyWorkerSubnet := netip.MustParsePrefix("172.28.0.0/24")
	execWorkerPool := netip.MustParsePrefix("172.31.0.0/16")
	out := make([]string, 0, len(hosts))
	for _, entry := range hosts {
		parts := strings.SplitN(strings.TrimSpace(entry), ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("%w: invalid extra_hosts entry %q", ErrValidation, entry)
		}
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		ipRaw := strings.TrimSpace(parts[1])
		if name == "" || name == "host.docker.internal" || name == "gateway.docker.internal" || ipRaw == "host-gateway" {
			return nil, fmt.Errorf("%w: forbidden extra_hosts mapping %q", ErrSecurityPolicyViolation, entry)
		}
		addr, err := netip.ParseAddr(ipRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid extra_hosts IP %q", ErrSecurityPolicyViolation, ipRaw)
		}
		unmapped := addr.Unmap()
		inAllowedPool := legacyWorkerSubnet.Contains(unmapped) || execWorkerPool.Contains(unmapped)
		isGatewayOrNet := false
		if unmapped.Is4() {
			oct := unmapped.As4()
			isGatewayOrNet = oct[3] == 0 || oct[3] == 1
		}
		if !inAllowedPool || isGatewayOrNet {
			return nil, fmt.Errorf("%w: extra_hosts IP %q must reside inside worker internal proxy range (not gateway)", ErrSecurityPolicyViolation, ipRaw)
		}
		out = append(out, name+":"+unmapped.String())
	}
	return out, nil
}

func hasExactCapDropAll(caps []string) bool {
	if len(caps) == 0 {
		return false
	}
	for _, c := range caps {
		if strings.EqualFold(strings.TrimSpace(c), "ALL") {
			return true
		}
	}
	return false
}

func isForbiddenNetworkMode(netMode string) bool {
	switch strings.ToLower(strings.TrimSpace(netMode)) {
	case "", "host", "bridge", "default", "container":
		return true
	default:
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(netMode)), "container:")
	}
}

func validateBindMounts(mounts []BindMount) ([]BindMount, error) {
	out := make([]BindMount, 0, len(mounts))
	seenTargets := make(map[string]struct{}, len(mounts))
	for _, m := range mounts {
		src := filepath.Clean(strings.TrimSpace(m.Source))
		dst := filepath.Clean(strings.TrimSpace(m.Target))
		if src == "" || dst == "" || !filepath.IsAbs(src) || !filepath.IsAbs(dst) {
			return nil, fmt.Errorf("%w: mount source and target must be clean absolute paths", ErrValidation)
		}
		if strings.Contains(m.Source, "..") || strings.Contains(m.Target, "..") {
			return nil, fmt.Errorf("%w: path traversal in mount is prohibited", ErrSecurityPolicyViolation)
		}
		if isForbiddenHostSource(src) {
			return nil, fmt.Errorf("%w: forbidden host bind mount source %q", ErrSecurityPolicyViolation, m.Source)
		}
		if resolved, err := filepath.EvalSymlinks(src); err == nil {
			if isForbiddenHostSource(filepath.Clean(resolved)) {
				return nil, fmt.Errorf("%w: bind mount symlink resolves to forbidden host path", ErrSecurityPolicyViolation)
			}
		}
		if dst == "/" || strings.HasPrefix(dst, "/var/run") || strings.Contains(strings.ToLower(dst), "docker.sock") {
			return nil, fmt.Errorf("%w: forbidden mount target %q", ErrSecurityPolicyViolation, m.Target)
		}
		if !m.ReadOnly && dst != "/work/out" {
			return nil, fmt.Errorf("%w: writable bind mount only permitted at /work/out (got %q)", ErrSecurityPolicyViolation, dst)
		}
		if _, dup := seenTargets[dst]; dup {
			return nil, fmt.Errorf("%w: duplicate mount target %q", ErrValidation, dst)
		}
		seenTargets[dst] = struct{}{}
		out = append(out, BindMount{
			Source:   src,
			Target:   dst,
			ReadOnly: m.ReadOnly,
		})
	}
	return out, nil
}

func isForbiddenHostSource(cleanSrc string) bool {
	lower := strings.ToLower(cleanSrc)
	if strings.HasSuffix(lower, ".sock") || strings.Contains(lower, "docker.sock") {
		return true
	}
	forbiddenExactOrPrefix := []string{
		"/",
		"/bin",
		"/boot",
		"/dev",
		"/etc",
		"/lib",
		"/lib64",
		"/proc",
		"/root",
		"/run",
		"/sbin",
		"/sys",
		"/usr",
		"/var/lib/docker",
		"/var/run",
	}
	for _, p := range forbiddenExactOrPrefix {
		if p == "/" {
			if lower == "/" {
				return true
			}
			continue
		}
		if lower == p || strings.HasPrefix(lower, p+"/") {
			return true
		}
	}
	return false
}

func validateTmpfsMounts(mounts []TmpfsMount, maxTmpfsMB int64) ([]TmpfsMount, error) {
	if len(mounts) == 0 {
		return []TmpfsMount{{
			Target: "/tmp",
			SizeMB: maxTmpfsMB,
			Exec:   false,
			Suid:   false,
		}}, nil
	}

	out := make([]TmpfsMount, 0, len(mounts))
	var totalMB int64
	seen := make(map[string]struct{}, len(mounts))
	for _, tm := range mounts {
		dst := filepath.Clean(strings.TrimSpace(tm.Target))
		if !isAllowedTmpfsTarget(dst) {
			return nil, fmt.Errorf("%w: tmpfs target %q not in allowlist (/tmp, /work/tmp, /work/out)", ErrSecurityPolicyViolation, tm.Target)
		}
		if tm.Exec || tm.Suid {
			return nil, fmt.Errorf("%w: tmpfs mount %q must prohibit exec and suid", ErrSecurityPolicyViolation, dst)
		}
		sz := tm.SizeMB
		if sz <= 0 {
			sz = maxTmpfsMB
		}
		if sz > maxTmpfsMB {
			return nil, fmt.Errorf("%w: tmpfs size %d MiB exceeds policy limit %d MiB", ErrResourcePolicyExceeded, sz, maxTmpfsMB)
		}
		totalMB += sz
		if totalMB > maxTmpfsMB {
			return nil, fmt.Errorf("%w: combined tmpfs size %d MiB exceeds policy limit %d MiB", ErrResourcePolicyExceeded, totalMB, maxTmpfsMB)
		}
		if _, dup := seen[dst]; dup {
			return nil, fmt.Errorf("%w: duplicate tmpfs target %q", ErrValidation, dst)
		}
		seen[dst] = struct{}{}
		out = append(out, TmpfsMount{
			Target: dst,
			SizeMB: sz,
			Exec:   false,
			Suid:   false,
		})
	}
	return out, nil
}

func isAllowedTmpfsTarget(cleanTarget string) bool {
	return cleanTarget == "/tmp" ||
		strings.HasPrefix(cleanTarget, "/tmp/") ||
		cleanTarget == "/work/tmp" ||
		cleanTarget == "/work/out"
}

func validateContainerEnv(env map[string]string) ([]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		key := strings.TrimSpace(k)
		if key == "" || strings.ContainsAny(key, "=\r\n\x00") || strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("%w: invalid environment entry %q", ErrValidation, k)
		}
		upper := strings.ToUpper(key)
		switch upper {
		case "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
			"SENTRIQ_MASTER_KEY", "SENTRIQ_DB_DSN", "SENTRIQ_JWT_SECRET",
			"SENTRIQ_WORKER_SIGNING_PRIVATE_KEY", "SENTRIQ_EGRESS_ADMIN_TOKEN",
			"SENTRIQ_EGRESS_HMAC_SECRET", "LD_PRELOAD":
			return nil, fmt.Errorf("%w: forbidden environment variable %q in worker container", ErrSecurityPolicyViolation, key)
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			if strings.Contains(v, "@") {
				return nil, fmt.Errorf("%w: proxy URL in %s must not embed credentials", ErrSecurityPolicyViolation, key)
			}
			parsedProxy, pErr := url.Parse(strings.TrimSpace(v))
			if pErr != nil || parsedProxy.User != nil || (parsedProxy.Scheme != "http" && parsedProxy.Scheme != "https") || parsedProxy.Host == "" {
				return nil, fmt.Errorf("%w: invalid proxy URL in %s", ErrSecurityPolicyViolation, key)
			}
		}
		out = append(out, key+"="+v)
	}
	return out, nil
}
