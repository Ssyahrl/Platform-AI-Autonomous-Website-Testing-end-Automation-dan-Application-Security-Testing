package ssrf

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

const (
	// KindLocalAIPolicy classifies violations of the Owner-only Local AI endpoint policy.
	KindLocalAIPolicy ErrorKind = "local_ai_policy_violation"
)

// ErrLocalAIPolicy indicates a destination violated the Local AI endpoint authorization rules.
var ErrLocalAIPolicy = errors.New("ssrf: local AI endpoint policy violation")

var (
	// DefaultLocalAIAllowedEndpoints defines the baseline backend-local inference ports
	// authorized for the deployment Owner in local/development environments (Ollama, LM Studio, vLLM).
	DefaultLocalAIAllowedEndpoints = []string{
		"127.0.0.1:11434",
		"localhost:11434",
		"127.0.0.1:1234",
		"localhost:1234",
		"127.0.0.1:8000",
		"localhost:8000",
	}

	// LocalAIForbiddenPorts blocks SSH, Docker daemon, PostgreSQL, Redis, and Control Plane ports
	// unconditionally even for Owner Local AI configurations.
	LocalAIForbiddenPorts = []uint16{
		22,   // SSH
		2375, // Docker daemon plaintext API
		2376, // Docker daemon TLS API
		5432, // PostgreSQL host
		5433, // PostgreSQL dev container
		6379, // Redis
		8090, // SENTRIQ Control Plane HTTP API
	}
)

// LocalAIAllowedEndpoint represents one explicitly authorized backend-reachable host:port for Owner Local AI.
type LocalAIAllowedEndpoint struct {
	Host string
	Port uint16
}

// LocalAIPolicy governs Owner-only Local AI connections without opening a general private-network SSRF bypass.
type LocalAIPolicy struct {
	BasePolicy       IPPolicy
	AllowedEndpoints []LocalAIAllowedEndpoint
	ForbiddenPorts   []uint16
}

// NewLocalAIPolicy validates and normalizes explicit host:port (or URL) entries for Owner Local AI.
func NewLocalAIPolicy(basePolicy IPPolicy, rawEndpoints []string) (LocalAIPolicy, error) {
	if !basePolicy.LabSubnet.IsValid() && !basePolicy.WorkerInternalSubnet.IsValid() {
		var err error
		basePolicy, err = NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
		if err != nil {
			return LocalAIPolicy{}, err
		}
	}

	pol := LocalAIPolicy{
		BasePolicy:     basePolicy,
		ForbiddenPorts: append([]uint16(nil), LocalAIForbiddenPorts...),
	}

	seen := make(map[string]struct{}, len(rawEndpoints))
	for _, raw := range rawEndpoints {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		ep, err := pol.parseAllowedEndpointEntry(trimmed)
		if err != nil {
			return LocalAIPolicy{}, err
		}
		key := ep.Host + ":" + strconv.FormatUint(uint64(ep.Port), 10)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		pol.AllowedEndpoints = append(pol.AllowedEndpoints, ep)
	}
	return pol, nil
}

func (p LocalAIPolicy) parseAllowedEndpointEntry(raw string) (LocalAIAllowedEndpoint, error) {
	var rawHost, rawPort, scheme string
	if strings.Contains(raw, "://") {
		u, err := parseAndVerifyBasicURL(raw, false)
		if err != nil {
			return LocalAIAllowedEndpoint{}, err
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return LocalAIAllowedEndpoint{}, newPolicyError(KindUnsupportedScheme, "LOCAL_AI_UNSUPPORTED_SCHEME", "local AI allowed endpoint must use http or https", ErrUnsupportedScheme)
		}
		rawHost = u.Hostname()
		rawPort = u.Port()
	} else {
		h, prt, err := net.SplitHostPort(raw)
		if err != nil {
			return LocalAIAllowedEndpoint{}, newPolicyError(KindLocalAIPolicy, "INVALID_LOCAL_AI_ENDPOINT", fmt.Sprintf("local AI allowed endpoint %q must be host:port or http(s)://host:port", raw), ErrLocalAIPolicy)
		}
		rawHost = h
		rawPort = prt
	}

	var port uint16
	if rawPort == "" {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	} else {
		p64, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || p64 == 0 {
			return LocalAIAllowedEndpoint{}, newPolicyError(KindForbiddenPort, "INVALID_PORT", "local AI endpoint port must be between 1 and 65535", ErrForbiddenPort)
		}
		port = uint16(p64)
	}
	if err := p.ValidatePort(port); err != nil {
		return LocalAIAllowedEndpoint{}, err
	}

	normHost, literalIP, isIP, err := normalizeLocalAIHost(rawHost)
	if err != nil {
		return LocalAIAllowedEndpoint{}, err
	}
	if isIP {
		if err := p.ValidateLocalAIIP(literalIP, normHost); err != nil {
			return LocalAIAllowedEndpoint{}, err
		}
	}

	return LocalAIAllowedEndpoint{
		Host: normHost,
		Port: port,
	}, nil
}

// ValidatePort ensures port is within 1..65535 and not an infrastructure/control-plane port.
func (p LocalAIPolicy) ValidatePort(port uint16) error {
	if port == 0 {
		return newPolicyError(KindForbiddenPort, "PORT_ZERO", "port must be between 1 and 65535", ErrForbiddenPort)
	}
	forbidden := p.ForbiddenPorts
	if len(forbidden) == 0 {
		forbidden = LocalAIForbiddenPorts
	}
	if slices.Contains(forbidden, port) {
		return newPolicyError(KindForbiddenPort, "FORBIDDEN_INTERNAL_PORT", fmt.Sprintf("port %d is reserved and prohibited for AI connections", port), ErrForbiddenPort)
	}
	return nil
}

// IsEndpointAllowed checks whether (host, port) matches an explicitly authorized Local AI endpoint.
func (p LocalAIPolicy) IsEndpointAllowed(host string, port uint16) bool {
	for _, ep := range p.AllowedEndpoints {
		if strings.EqualFold(ep.Host, host) && ep.Port == port {
			return true
		}
	}
	return false
}

// ValidateLocalAIIP validates a literal or DNS-resolved IP address for an Owner Local AI endpoint
// using centralized IPv4/IPv6 classification. Metadata endpoints, unspecified, multicast,
// special-purpose ranges, worker/egress/lab subnets, and DNS-rebinding of non-localhost
// hostnames to loopback are strictly rejected.
func (p LocalAIPolicy) ValidateLocalAIIP(addr netip.Addr, expectedHost string) error {
	cls := sharedssrf.ClassifyIP(addr)
	if cls.Class == IPClassInvalid {
		return newStagePolicyError(StageIPClassification, KindForbiddenIP, cls.ReasonCode, cls.Message, ErrForbiddenIP)
	}
	if cls.IsNAT64 && cls.EmbeddedIPv4.IsValid() {
		return p.ValidateLocalAIIP(cls.EmbeddedIPv4, expectedHost)
	}

	switch cls.Class {
	case IPClassUnspecified, IPClassLinkLocal, IPClassMulticast, IPClassSpecialReserved:
		code := "LOCAL_AI_FORBIDDEN_IPV4"
		if cls.IsIPv6 {
			code = "LOCAL_AI_FORBIDDEN_IPV6"
		}
		return newStagePolicyError(StageIPClassification, KindForbiddenIP, code, cls.Message, ErrForbiddenIP)
	}

	unmapped := cls.Normalized
	if sharedssrf.IsAWSMetadataIPv6(unmapped) {
		return newStagePolicyError(StageIPClassification, KindForbiddenIP, "LOCAL_AI_FORBIDDEN_IPV6", "destination IPv6 belongs to blocked cloud metadata range", ErrForbiddenIP)
	}
	if unmapped.Is4() {
		if p.BasePolicy.WorkerInternalSubnet.IsValid() && p.BasePolicy.WorkerInternalSubnet.Contains(unmapped) {
			return newStagePolicyError(StageIPClassification, KindForbiddenIP, "LOCAL_AI_FORBIDDEN_WORKER_SUBNET", "local AI cannot target internal worker subnet", ErrForbiddenIP)
		}
		if p.BasePolicy.EgressExternalSubnet.IsValid() && p.BasePolicy.EgressExternalSubnet.Contains(unmapped) {
			return newStagePolicyError(StageIPClassification, KindForbiddenIP, "LOCAL_AI_FORBIDDEN_EGRESS_SUBNET", "local AI cannot target internal egress subnet", ErrForbiddenIP)
		}
		if p.BasePolicy.LabSubnet.IsValid() && p.BasePolicy.LabSubnet.Contains(unmapped) {
			return newStagePolicyError(StageIPClassification, KindForbiddenIP, "LOCAL_AI_FORBIDDEN_LAB_SUBNET", "local AI cannot target private lab target subnet", ErrForbiddenIP)
		}
	}

	_, hostParseErr := netip.ParseAddr(expectedHost)
	hostIsIPLiteral := hostParseErr == nil
	if strings.EqualFold(expectedHost, "localhost") {
		if cls.Class != IPClassLoopback {
			return newStagePolicyError(StageIPClassification, KindForbiddenIP, "LOCAL_AI_LOCALHOST_MISMATCH", "localhost must resolve strictly to a loopback IP address", ErrForbiddenIP)
		}
		return nil
	}
	if !hostIsIPLiteral && cls.Class == IPClassLoopback {
		return newStagePolicyError(StageDNSResolution, KindForbiddenIP, "LOCAL_AI_DNS_REBIND_LOOPBACK", "non-localhost DNS hostname resolved to loopback IP (DNS rebinding blocked)", ErrForbiddenIP)
	}
	return nil
}

// ValidateCloudAIURL validates a Cloud AI provider base/request URL.
// Cloud AI strictly requires HTTPS and globally routable public destinations.
func ValidateCloudAIURL(raw string, policy IPPolicy) (CanonicalTarget, error) {
	target, err := ValidateWebsiteURL(raw, policy, false, nil)
	if err != nil {
		return CanonicalTarget{}, err
	}
	if target.Scheme != "https" {
		return CanonicalTarget{}, newPolicyError(KindUnsupportedScheme, "CLOUD_AI_REQUIRES_HTTPS", "cloud AI endpoints must use https", ErrUnsupportedScheme)
	}
	return target, nil
}

// ValidateLocalAIURL validates and canonicalizes an Owner Local AI URL against LocalAIPolicy.
func ValidateLocalAIURL(raw string, policy LocalAIPolicy) (CanonicalTarget, error) {
	u, err := parseAndVerifyBasicURL(raw, false)
	if err != nil {
		return CanonicalTarget{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return CanonicalTarget{}, newPolicyError(KindUnsupportedScheme, "LOCAL_AI_UNSUPPORTED_SCHEME", "local AI URL must use http or https", ErrUnsupportedScheme)
	}
	if u.Host == "" {
		return CanonicalTarget{}, newPolicyError(KindInvalidURL, "MISSING_HOST", "URL host is required", ErrInvalidURL)
	}

	rawHost := u.Hostname()
	rawPortStr := u.Port()
	hasExplicitPort := rawPortStr != ""

	var port uint16
	if rawPortStr == "" {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	} else {
		p64, parseErr := strconv.ParseUint(rawPortStr, 10, 16)
		if parseErr != nil || p64 == 0 {
			return CanonicalTarget{}, newPolicyError(KindForbiddenPort, "INVALID_PORT", "URL port must be between 1 and 65535", ErrForbiddenPort)
		}
		port = uint16(p64)
	}
	if err := policy.ValidatePort(port); err != nil {
		return CanonicalTarget{}, err
	}

	normHost, literalIP, isIP, err := normalizeLocalAIHost(rawHost)
	if err != nil {
		return CanonicalTarget{}, err
	}
	if isIP {
		if err := policy.ValidateLocalAIIP(literalIP, normHost); err != nil {
			return CanonicalTarget{}, err
		}
	}

	if !policy.IsEndpointAllowed(normHost, port) {
		return CanonicalTarget{}, newStagePolicyError(
			StageHostname,
			KindLocalAIPolicy,
			"LOCAL_AI_ENDPOINT_UNAUTHORIZED",
			"local AI endpoint is not in the authorized local AI allowlist",
			ErrLocalAIPolicy,
		)
	}

	canonicalHostPort := formatCanonicalAuthority(normHost, rawPortStr, hasExplicitPort, isIP)
	rebuilt := url.URL{
		Scheme:   scheme,
		Host:     canonicalHostPort,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
	}

	return CanonicalTarget{
		RawURL:          raw,
		CanonicalURL:    rebuilt.String(),
		Scheme:          scheme,
		Host:            normHost,
		Port:            port,
		HasExplicitPort: hasExplicitPort,
		IsIPLiteral:     isIP,
		LiteralIP:       literalIP,
	}, nil
}

// ResolveAndValidateLocalAIHost resolves an authorized Local AI host via resolver
// and validates every returned IP against LocalAIPolicy.
func ResolveAndValidateLocalAIHost(
	ctx context.Context,
	resolver Resolver,
	policy LocalAIPolicy,
	host string,
	port uint16,
) ([]netip.Addr, error) {
	if resolver == nil {
		resolver = StdResolver{}
	}
	if err := policy.ValidatePort(port); err != nil {
		return nil, err
	}
	normHost, literalIP, isIP, err := normalizeLocalAIHost(host)
	if err != nil {
		return nil, err
	}
	if !policy.IsEndpointAllowed(normHost, port) {
		return nil, newPolicyError(
			KindLocalAIPolicy,
			"LOCAL_AI_ENDPOINT_UNAUTHORIZED",
			fmt.Sprintf("local AI endpoint %s:%d is not authorized", normHost, port),
			ErrLocalAIPolicy,
		)
	}
	if isIP {
		if err := policy.ValidateLocalAIIP(literalIP, normHost); err != nil {
			return nil, err
		}
		return []netip.Addr{literalIP}, nil
	}

	addrs, err := resolver.LookupNetIP(ctx, "ip", normHost)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, newPolicyError(KindTimeout, "DNS_TIMEOUT", "DNS lookup timed out", ErrTimeout)
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, newPolicyError(KindTimeout, "DNS_TIMEOUT", "DNS lookup timed out", ErrTimeout)
		}
		return nil, newPolicyError(KindDNSResolution, "DNS_LOOKUP_FAILED", "local AI hostname could not be resolved", ErrDNSResolution)
	}
	if len(addrs) == 0 {
		return nil, newPolicyError(KindDNSResolution, "DNS_NO_RECORDS", "DNS lookup returned no IP addresses", ErrDNSResolution)
	}

	validated := make([]netip.Addr, 0, len(addrs))
	for _, rawAddr := range addrs {
		unmapped := rawAddr.Unmap()
		if err := policy.ValidateLocalAIIP(unmapped, normHost); err != nil {
			return nil, err
		}
		validated = append(validated, unmapped)
	}
	return validated, nil
}

// CloudAIHTTPClient executes outbound HTTPS requests to Cloud AI providers with full SSRF and redirect protection.
type CloudAIHTTPClient struct {
	inner *SafeHTTPClient
}

// NewCloudAIHTTPClient constructs an HTTPS-only, public-IP-pinned (or proxy-routed) HTTP client for Cloud AI providers.
func NewCloudAIHTTPClient(cfg ClientConfig) (*CloudAIHTTPClient, error) {
	cfg.IsPrivateLab = false
	cfg.LabEndpoints = nil
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 45 * time.Second
	}
	safeClient, err := NewSafeHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	safeClient.EgressPolicy.Mode = EgressModePublicHTTPS
	safeClient.HTTPClient.CheckRedirect = buildEgressRedirectValidator(safeClient.EgressPolicy, cfg.Resolver)
	return &CloudAIHTTPClient{inner: safeClient}, nil
}

// Do validates the request URL under Cloud AI HTTPS-only rules and executes it via the IP-pinned or proxy-routed transport.
func (c *CloudAIHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, newPolicyError(KindInvalidURL, "EMPTY_URL", "HTTP request URL is required", ErrInvalidURL)
	}
	if _, err := c.inner.EgressPolicy.ValidateURL(req.URL.String()); err != nil {
		return nil, err
	}
	// #nosec G704 -- URL is strictly validated by EgressPolicy (HTTPS + IPPolicy + AllowedHosts) and dialed via SafeHTTPClient.
	resp, err := c.inner.HTTPClient.Do(req)
	if err != nil {
		return nil, classifyHTTPError(err)
	}
	return resp, nil
}

// LocalAIClientConfig configures the Owner-only Local AI HTTP client.
type LocalAIClientConfig struct {
	Policy         LocalAIPolicy
	Resolver       Resolver
	MaxRedirects   int
	DialTimeout    time.Duration
	RequestTimeout time.Duration
	TLSConfig      *tls.Config
	dialRawForTest func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
}

// LocalAIHTTPClient executes outbound HTTP(S) requests solely to explicitly authorized Local AI endpoints.
type LocalAIHTTPClient struct {
	HTTPClient *http.Client
	Config     LocalAIClientConfig
}

// NewLocalAIHTTPClient builds an IP-pinned HTTP client restricted to LocalAIPolicy.AllowedEndpoints
// that blocks cross-origin redirects, metadata IPs, forbidden ports, and DNS rebinding.
func NewLocalAIHTTPClient(cfg LocalAIClientConfig) (*LocalAIHTTPClient, error) {
	if cfg.Resolver == nil {
		cfg.Resolver = StdResolver{}
	}
	if cfg.MaxRedirects <= 0 {
		cfg.MaxRedirects = 2
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 60 * time.Second
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           buildLocalAIPinnedDialContext(cfg),
		TLSClientConfig:       cfg.TLSConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   cfg.DialTimeout,
		ResponseHeaderTimeout: cfg.RequestTimeout,
		DisableKeepAlives:     true,
	}

	client := &http.Client{
		Transport:     transport,
		Timeout:       cfg.RequestTimeout,
		CheckRedirect: buildLocalAIRedirectValidator(cfg),
	}

	return &LocalAIHTTPClient{
		HTTPClient: client,
		Config:     cfg,
	}, nil
}

// Do validates the target URL against LocalAIPolicy and performs the IP-pinned request.
func (c *LocalAIHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, newPolicyError(KindInvalidURL, "EMPTY_URL", "HTTP request URL is required", ErrInvalidURL)
	}
	if _, err := ValidateLocalAIURL(req.URL.String(), c.Config.Policy); err != nil {
		return nil, err
	}
	// #nosec G704 -- URL is strictly validated against LocalAIPolicy.AllowedEndpoints and dialed via IP-pinned LocalAIHTTPClient.
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, classifyHTTPError(err)
	}
	return resp, nil
}

func buildLocalAIPinnedDialContext(cfg LocalAIClientConfig) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, newPolicyError(KindInvalidHostname, "INVALID_DIAL_ADDRESS", "malformed dial address", ErrInvalidHostname)
		}
		p64, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p64 == 0 {
			return nil, newPolicyError(KindForbiddenPort, "INVALID_DIAL_PORT", "invalid dial TCP port", ErrForbiddenPort)
		}
		port := uint16(p64)

		pinnedIPs, err := ResolveAndValidateLocalAIHost(ctx, cfg.Resolver, cfg.Policy, host, port)
		if err != nil {
			return nil, err
		}

		normHost, _, _, normErr := normalizeLocalAIHost(host)
		if normErr != nil {
			return nil, normErr
		}

		baseDialer := &net.Dialer{
			Timeout: cfg.DialTimeout,
			Control: func(_ string, socketAddr string, _ syscall.RawConn) error {
				ipStr, sockPortStr, splitErr := net.SplitHostPort(socketAddr)
				if splitErr != nil {
					return newPolicyError(KindForbiddenIP, "INVALID_SOCKET_ADDR", "malformed destination socket address", ErrForbiddenIP)
				}
				parsedIP, parseErr := netip.ParseAddr(ipStr)
				if parseErr != nil {
					return newPolicyError(KindForbiddenIP, "INVALID_SOCKET_IP", "malformed destination socket IP", ErrForbiddenIP)
				}
				sp64, spErr := strconv.ParseUint(sockPortStr, 10, 16)
				if spErr != nil || sp64 == 0 {
					return newPolicyError(KindForbiddenPort, "INVALID_SOCKET_PORT", "malformed destination socket port", ErrForbiddenPort)
				}
				sp := uint16(sp64)
				if portErr := cfg.Policy.ValidatePort(sp); portErr != nil {
					return portErr
				}
				if !cfg.Policy.IsEndpointAllowed(normHost, sp) {
					return newPolicyError(KindLocalAIPolicy, "LOCAL_AI_SOCKET_UNAUTHORIZED", "destination socket port is not authorized for local AI", ErrLocalAIPolicy)
				}
				return cfg.Policy.ValidateLocalAIIP(parsedIP.Unmap(), normHost)
			},
		}

		var lastErr error
		for _, ip := range pinnedIPs {
			dialTarget := net.JoinHostPort(ip.String(), portStr)
			var (
				conn    net.Conn
				dialErr error
			)
			if cfg.dialRawForTest != nil {
				conn, dialErr = cfg.dialRawForTest(ctx, network, dialTarget)
			} else {
				conn, dialErr = baseDialer.DialContext(ctx, network, dialTarget)
			}
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, newPolicyError(KindTimeout, "DIAL_TIMEOUT", "connection to local AI endpoint timed out", ErrTimeout)
			}
		}

		var polErr *PolicyError
		if errors.As(lastErr, &polErr) {
			return nil, polErr
		}
		var netErr net.Error
		if errors.As(lastErr, &netErr) && netErr.Timeout() {
			return nil, newPolicyError(KindTimeout, "DIAL_TIMEOUT", "connection to local AI endpoint timed out", ErrTimeout)
		}
		return nil, newPolicyError(KindDialFailed, "DIAL_FAILED", "failed to connect to local AI endpoint", ErrDialFailed)
	}
}

func buildLocalAIRedirectValidator(cfg LocalAIClientConfig) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > cfg.MaxRedirects {
			return newPolicyError(KindRedirectBlocked, "REDIRECT_LIMIT_EXCEEDED", "local AI redirect limit exceeded", ErrRedirectBlocked)
		}
		if req == nil || req.URL == nil || len(via) == 0 || via[0].URL == nil {
			return newPolicyError(KindRedirectBlocked, "MISSING_REDIRECT_URL", "redirect destination URL is missing", ErrRedirectBlocked)
		}

		initialCanon, err := ValidateLocalAIURL(via[0].URL.String(), cfg.ConfigOriginPolicy())
		if err != nil {
			return newPolicyError(KindRedirectBlocked, "REDIRECT_ORIGIN_INVALID", "initial local AI URL failed policy check", ErrRedirectBlocked)
		}
		nextCanon, err := ValidateLocalAIURL(req.URL.String(), cfg.Policy)
		if err != nil {
			return newPolicyError(KindRedirectBlocked, "REDIRECT_POLICY_VIOLATION", fmt.Sprintf("local AI redirect blocked: %s", err.Error()), errors.Join(ErrRedirectBlocked, err))
		}
		if nextCanon.Scheme != initialCanon.Scheme || !strings.EqualFold(nextCanon.Host, initialCanon.Host) || nextCanon.Port != initialCanon.Port {
			return newPolicyError(
				KindRedirectBlocked,
				"REDIRECT_ORIGIN_CHANGE_BLOCKED",
				"local AI redirects cannot leave the explicitly authorized scheme, host, and port",
				ErrRedirectBlocked,
			)
		}
		if _, err := ResolveAndValidateLocalAIHost(req.Context(), cfg.Resolver, cfg.Policy, nextCanon.Host, nextCanon.Port); err != nil {
			return newPolicyError(KindRedirectBlocked, "REDIRECT_DNS_BLOCKED", fmt.Sprintf("local AI redirect IP blocked: %s", err.Error()), errors.Join(ErrRedirectBlocked, err))
		}
		return nil
	}
}

// ConfigOriginPolicy returns the policy stored on LocalAIClientConfig.
func (c LocalAIClientConfig) ConfigOriginPolicy() LocalAIPolicy {
	return c.Policy
}

func normalizeLocalAIHost(rawHost string) (string, netip.Addr, bool, error) {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "EMPTY_HOSTNAME", "hostname must not be empty", ErrInvalidHostname)
	}
	if strings.ContainsAny(host, " \t\r\n/@\\#?") {
		return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "ILLEGAL_HOST_CHARS", "hostname contains prohibited characters", ErrInvalidHostname)
	}
	for _, r := range host {
		if r == '\u3002' || r == '\uff0e' || r == '\uff61' || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "SUSPICIOUS_HOST_UNICODE", "hostname contains prohibited Unicode control or confusable dot characters", ErrInvalidHostname)
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		return unmapped.String(), unmapped, true, nil
	}
	if strings.HasSuffix(host, ".") {
		return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "TRAILING_DOT_HOST", "hostname must not end with a trailing dot", ErrInvalidHostname)
	}
	if looksLikeObfuscatedIPv4(host) {
		return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "OBFUSCATED_IP", "obfuscated IPv4 notations are prohibited", ErrInvalidHostname)
	}
	asciiHost, err := normalizeHostIDNA(host)
	if err != nil {
		return "", netip.Addr{}, false, err
	}
	if len(asciiHost) > maxHostnameLen {
		return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "HOSTNAME_TOO_LONG", "hostname exceeds 253 characters", ErrInvalidHostname)
	}
	for _, lbl := range strings.Split(asciiHost, ".") {
		if !isValidDNSLabel(lbl) {
			return "", netip.Addr{}, false, newPolicyError(KindInvalidHostname, "INVALID_DNS_LABEL", "hostname contains an invalid DNS label", ErrInvalidHostname)
		}
	}
	return asciiHost, netip.Addr{}, false, nil
}
