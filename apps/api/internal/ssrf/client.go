package ssrf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

const (
	// DefaultMaxRedirects caps HTTP redirect chains followed during target validation.
	DefaultMaxRedirects = 5
	// DefaultDialTimeout bounds per-connection TCP dial duration.
	DefaultDialTimeout = 5 * time.Second
	// DefaultRequestTimeout bounds total HTTP validation duration including redirects.
	DefaultRequestTimeout = 10 * time.Second
	// DefaultMaxResponseBytes limits HTTP validation response reads to prevent OOM.
	DefaultMaxResponseBytes int64 = 1 << 20 // 1 MiB
)

// ClientConfig configures SafeHTTPClient creation and validation limits.
type ClientConfig struct {
	Policy           IPPolicy
	Resolver         Resolver
	IsPrivateLab     bool
	LabEndpoints     []LabEndpoint
	AllowedHosts     []string
	ProxyURL         string
	RequireProxy     bool
	MaxRedirects     int
	DialTimeout      time.Duration
	RequestTimeout   time.Duration
	MaxResponseBytes int64
	TLSConfig        *tls.Config
	dialRawForTest   func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
}

// SafeHTTPClient wraps an *http.Client hardened against SSRF, DNS rebinding, and unsafe redirects.
type SafeHTTPClient struct {
	HTTPClient       *http.Client
	Config           ClientConfig
	EgressPolicy     EgressPolicy
	MaxResponseBytes int64
}

// ValidationResult describes the outcome of a validated HTTP target probe.
type ValidationResult struct {
	Target     CanonicalTarget
	FinalURL   string
	StatusCode int
}

// NewSafeHTTPClient builds an HTTP client that resolves DNS strictly via cfg.Resolver,
// validates all IPs, dials directly to a pinned IP (no second DNS lookup), verifies
// socket addresses in net.Dialer.Control as defense-in-depth, preserves original
// Host/TLS SNI, and re-validates every redirect hop.
func NewSafeHTTPClient(cfg ClientConfig) (*SafeHTTPClient, error) {
	if cfg.Resolver == nil {
		cfg.Resolver = StdResolver{}
	}
	if cfg.MaxRedirects <= 0 {
		cfg.MaxRedirects = DefaultMaxRedirects
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if !cfg.Policy.LabSubnet.IsValid() && !cfg.Policy.WorkerInternalSubnet.IsValid() {
		defaultPol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
		if err != nil {
			return nil, err
		}
		cfg.Policy = defaultPol
	}

	mode := EgressModePublicWeb
	if cfg.IsPrivateLab {
		mode = EgressModePrivateLab
	}
	egressPol, err := NewEgressPolicy(EgressPolicyConfig{
		Mode:         mode,
		IPPolicy:     cfg.Policy,
		AllowedHosts: cfg.AllowedHosts,
		IsPrivateLab: cfg.IsPrivateLab,
		LabEndpoints: cfg.LabEndpoints,
		ProxyURL:     cfg.ProxyURL,
		RequireProxy: cfg.RequireProxy,
		MaxRedirects: cfg.MaxRedirects,
		DialTimeout:  cfg.DialTimeout,
	})
	if err != nil {
		return nil, err
	}

	proxyFunc, err := egressPol.TransportProxyFunc()
	if err != nil {
		return nil, err
	}

	dialCtxFn := buildPinnedDialContext(cfg)
	if egressPol.ProxyURL != nil {
		dialCtxFn = buildProxyOnlyDialContext(cfg, egressPol.ProxyURL)
	}

	tlsCfg := cloneSafeTLSConfig(cfg.TLSConfig)

	transport := &http.Transport{
		Proxy:                 proxyFunc, // Explicitly nil unless validated ProxyURL is configured; never reads ambient HTTP_PROXY env vars.
		DialContext:           dialCtxFn,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   cfg.DialTimeout,
		ResponseHeaderTimeout: cfg.RequestTimeout,
		DisableKeepAlives:     true, // Prevent stale socket reuse if DNS policy changes between validations.
	}

	client := &http.Client{
		Transport:     transport,
		Timeout:       cfg.RequestTimeout,
		CheckRedirect: buildEgressRedirectValidator(egressPol, cfg.Resolver),
	}

	return &SafeHTTPClient{
		HTTPClient:       client,
		Config:           cfg,
		EgressPolicy:     egressPol,
		MaxResponseBytes: cfg.MaxResponseBytes,
	}, nil
}

// ValidateReachable validates URL syntax/policy, resolves DNS, performs a safe
// HTTP GET request through the IP-pinned dialer, drains at most MaxResponseBytes,
// and classifies errors into structured *PolicyError values.
func (c *SafeHTTPClient) ValidateReachable(ctx context.Context, rawURL string, isGitHubRepo bool) (ValidationResult, error) {
	if isGitHubRepo && c.Config.IsPrivateLab {
		return ValidationResult{}, newPolicyError(KindPrivateLabPolicy, "GITHUB_NOT_PRIVATE_LAB", "GitHub repository targets cannot be configured as private lab endpoints", ErrPrivateLabPolicy)
	}
	var target CanonicalTarget
	var err error
	if isGitHubRepo {
		target, err = ValidateGitHubRepoURL(rawURL)
	} else {
		target, err = c.EgressPolicy.ValidateURL(rawURL)
	}
	if err != nil {
		return ValidationResult{}, err
	}

	if c.EgressPolicy.ProxyURL == nil {
		if _, err := ResolveAndValidateHost(
			ctx,
			c.Config.Resolver,
			c.Config.Policy,
			target.Host,
			target.Port,
			c.Config.IsPrivateLab && !isGitHubRepo,
			c.Config.LabEndpoints,
		); err != nil {
			return ValidationResult{}, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.CanonicalURL, nil)
	if err != nil {
		return ValidationResult{}, newPolicyError(KindInvalidURL, "BUILD_REQUEST_FAILED", "failed to construct HTTP validation request", ErrInvalidURL)
	}
	req.Header.Set("User-Agent", "SENTRIQ-TargetValidator/1.0")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return ValidationResult{}, classifyHTTPError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, c.MaxResponseBytes))

	finalURL := target.CanonicalURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	return ValidationResult{
		Target:     target,
		FinalURL:   finalURL,
		StatusCode: resp.StatusCode,
	}, nil
}

func buildPinnedDialContext(cfg ClientConfig) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, _, _, err := sharedssrf.DialPinned(ctx, sharedssrf.PinnedDialConfig{
			Policy:         cfg.Policy,
			Resolver:       cfg.Resolver,
			IsPrivateLab:   cfg.IsPrivateLab,
			LabEndpoints:   cfg.LabEndpoints,
			DialTimeout:    cfg.DialTimeout,
			DialRawForTest: cfg.dialRawForTest,
		}, network, addr)
		return conn, err
	}
}

func buildProxyOnlyDialContext(cfg ClientConfig, proxyURL *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyPort := proxyURL.Port()
	if proxyPort == "" {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	expectedAuthority := net.JoinHostPort(strings.ToLower(proxyURL.Hostname()), proxyPort)
	baseDialer := &net.Dialer{Timeout: cfg.DialTimeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, err := net.SplitHostPort(addr)
		if err != nil || net.JoinHostPort(strings.ToLower(h), p) != expectedAuthority {
			return nil, newStagePolicyError(StageProxyPolicy, KindDialFailed, "DIRECT_DIAL_BLOCKED_PROXY_ONLY", "direct outbound connection bypassed configured egress proxy", ErrDialFailed)
		}
		if cfg.dialRawForTest != nil {
			return cfg.dialRawForTest(ctx, network, addr)
		}
		return baseDialer.DialContext(ctx, network, addr)
	}
}

func cloneSafeTLSConfig(in *tls.Config) *tls.Config {
	if in == nil {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cp := in.Clone()
	if cp.MinVersion == 0 {
		cp.MinVersion = tls.VersionTLS12
	}
	return cp
}

func buildEgressRedirectValidator(pol EgressPolicy, resolver Resolver) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req == nil || req.URL == nil {
			return newStagePolicyError(StageRedirect, KindRedirectBlocked, "MISSING_REDIRECT_URL", "redirect destination URL is missing", ErrRedirectBlocked)
		}
		initialScheme := ""
		if len(via) > 0 && via[0].URL != nil {
			initialScheme = via[0].URL.Scheme
		}
		_, err := pol.ValidateRedirect(req.Context(), resolver, initialScheme, req.URL.String(), len(via))
		return err
	}
}

func classifyHTTPError(err error) error {
	var polErr *PolicyError
	if errors.As(err, &polErr) {
		return polErr
	}
	var certInvalid x509.CertificateInvalidError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var recErr tls.RecordHeaderError
	if errors.As(err, &certInvalid) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &recErr) {
		return newStagePolicyError(StageTLS, KindDialFailed, "TLS_VERIFICATION_FAILED", "TLS certificate or handshake verification failed", ErrDialFailed)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return newPolicyError(KindTimeout, "HTTP_TIMEOUT", "HTTP validation timed out", ErrTimeout)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return newPolicyError(KindTimeout, "HTTP_TIMEOUT", "HTTP validation timed out", ErrTimeout)
	}
	return newPolicyError(KindDialFailed, "HTTP_REQUEST_FAILED", "failed to validate target HTTP reachability", ErrDialFailed)
}
