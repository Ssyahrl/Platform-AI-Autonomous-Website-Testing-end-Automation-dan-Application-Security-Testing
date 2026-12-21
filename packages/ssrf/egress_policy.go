package ssrf

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EgressMode selects the destination security posture enforced by an EgressPolicy.
type EgressMode string

const (
	// EgressModePublicHTTPS enforces HTTPS-only public IPv4/IPv6 destinations (e.g., AI API providers).
	EgressModePublicHTTPS EgressMode = "public_https"
	// EgressModePublicWeb enforces HTTP/HTTPS public IPv4/IPv6 destinations.
	EgressModePublicWeb EgressMode = "public_web"
	// EgressModePrivateLab enforces explicit registered lab endpoint pinning.
	EgressModePrivateLab EgressMode = "private_lab"
)

// AllowedHostEntry represents one normalized hostname or host:port entry in an EgressPolicy allowlist.
type AllowedHostEntry struct {
	Host    string
	Port    uint16
	HasPort bool
}

// EgressPolicyConfig configures a provider-agnostic EgressPolicy.
type EgressPolicyConfig struct {
	Mode         EgressMode
	IPPolicy     IPPolicy
	AllowedHosts []string
	IsPrivateLab bool
	LabEndpoints []LabEndpoint
	ProxyURL     string
	RequireProxy bool
	MaxRedirects int
	DialTimeout  time.Duration
}

// EgressPolicy enforces centralized URL, hostname-allowlist, DNS, IP-classification,
// redirect, and proxy-only egress rules independently of any specific AI provider.
type EgressPolicy struct {
	Mode         EgressMode
	IPPolicy     IPPolicy
	AllowedHosts []AllowedHostEntry
	IsPrivateLab bool
	LabEndpoints []LabEndpoint
	ProxyURL     *url.URL
	RequireProxy bool
	MaxRedirects int
	DialTimeout  time.Duration
}

// NewEgressPolicy constructs and validates an EgressPolicy from configuration.
func NewEgressPolicy(cfg EgressPolicyConfig) (EgressPolicy, error) {
	mode := cfg.Mode
	if mode == "" {
		if cfg.IsPrivateLab {
			mode = EgressModePrivateLab
		} else {
			mode = EgressModePublicHTTPS
		}
	}
	switch mode {
	case EgressModePublicHTTPS, EgressModePublicWeb, EgressModePrivateLab:
	default:
		return EgressPolicy{}, NewStagePolicyError(StageProxyPolicy, KindInvalidURL, "INVALID_EGRESS_MODE", "unsupported egress policy mode", ErrInvalidURL)
	}
	if mode == EgressModePrivateLab {
		cfg.IsPrivateLab = true
	}

	ipPol := cfg.IPPolicy
	if !ipPol.LabSubnet.IsValid() && !ipPol.WorkerInternalSubnet.IsValid() {
		var err error
		ipPol, err = NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
		if err != nil {
			return EgressPolicy{}, err
		}
	}

	allowEntries, err := parseAllowedHostEntries(cfg.AllowedHosts, ipPol, cfg.IsPrivateLab)
	if err != nil {
		return EgressPolicy{}, err
	}

	var parsedProxy *url.URL
	rawProxy := strings.TrimSpace(cfg.ProxyURL)
	if rawProxy != "" {
		parsedProxy, err = ValidateProxyURL(rawProxy)
		if err != nil {
			return EgressPolicy{}, err
		}
	} else if cfg.RequireProxy {
		return EgressPolicy{}, NewStagePolicyError(StageProxyPolicy, KindInvalidURL, "PROXY_REQUIRED", "outbound egress requires an explicit proxy URL; direct outbound connections are prohibited", ErrInvalidURL)
	}

	maxRedirects := cfg.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 5
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}

	return EgressPolicy{
		Mode:         mode,
		IPPolicy:     ipPol,
		AllowedHosts: allowEntries,
		IsPrivateLab: cfg.IsPrivateLab,
		LabEndpoints: append([]LabEndpoint(nil), cfg.LabEndpoints...),
		ProxyURL:     parsedProxy,
		RequireProxy: cfg.RequireProxy,
		MaxRedirects: maxRedirects,
		DialTimeout:  dialTimeout,
	}, nil
}

// ValidateProxyURL validates an explicit HTTP/HTTPS egress proxy URL without permitting userinfo or traversal.
func ValidateProxyURL(raw string) (*url.URL, error) {
	u, err := ParseAndVerifyBasicURL(strings.TrimSpace(raw), true)
	if err != nil {
		var polErr *PolicyError
		if errors.As(err, &polErr) {
			return nil, polErr.WithStage(StageProxyPolicy)
		}
		return nil, NewStagePolicyError(StageProxyPolicy, KindInvalidURL, "INVALID_PROXY_URL", "egress proxy URL is invalid", ErrInvalidURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, NewStagePolicyError(StageProxyPolicy, KindUnsupportedScheme, "INVALID_PROXY_SCHEME", "egress proxy URL must use http or https", ErrUnsupportedScheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, NewStagePolicyError(StageProxyPolicy, KindInvalidURL, "MISSING_PROXY_HOST", "egress proxy host is required", ErrInvalidURL)
	}
	if pStr := u.Port(); pStr != "" {
		p64, parseErr := strconv.ParseUint(pStr, 10, 16)
		if parseErr != nil || p64 == 0 {
			return nil, NewStagePolicyError(StageProxyPolicy, KindForbiddenPort, "INVALID_PROXY_PORT", "egress proxy port must be between 1 and 65535", ErrForbiddenPort)
		}
	}
	return u, nil
}

// ValidateURL validates and canonicalizes rawURL under the policy's mode, IP/port rules, and hostname allowlist.
func (p EgressPolicy) ValidateURL(rawURL string) (CanonicalTarget, error) {
	canon, err := ValidateWebsiteURL(rawURL, p.IPPolicy, p.IsPrivateLab, p.LabEndpoints)
	if err != nil {
		return CanonicalTarget{}, err
	}
	if p.Mode == EgressModePublicHTTPS && canon.Scheme != "https" {
		return CanonicalTarget{}, NewStagePolicyError(StageScheme, KindUnsupportedScheme, "HTTPS_REQUIRED", "egress policy requires https scheme", ErrUnsupportedScheme)
	}
	if len(p.AllowedHosts) > 0 && !p.IsHostAllowed(canon.Host, canon.Port) {
		return CanonicalTarget{}, NewStagePolicyError(StageHostname, KindInvalidHostname, "HOST_NOT_ALLOWLISTED", "destination host is not in the configured egress allowlist", ErrInvalidHostname)
	}
	return canon, nil
}

// IsHostAllowed reports whether (host, port) matches AllowedHosts (or true when no allowlist is configured).
func (p EgressPolicy) IsHostAllowed(host string, port uint16) bool {
	if len(p.AllowedHosts) == 0 {
		return true
	}
	norm := strings.ToLower(strings.TrimSpace(host))
	for _, entry := range p.AllowedHosts {
		if !strings.EqualFold(entry.Host, norm) {
			continue
		}
		if entry.HasPort && entry.Port != port {
			continue
		}
		return true
	}
	return false
}

// ValidateRedirect validates a redirect hop against scheme, hop limit, IP policy, DNS, and AllowedHosts.
func (p EgressPolicy) ValidateRedirect(
	ctx context.Context,
	resolver Resolver,
	initialScheme string,
	nextURL string,
	hopCount int,
) (CanonicalTarget, error) {
	canon, err := ValidateRedirectHop(ctx, initialScheme, nextURL, hopCount, p.MaxRedirects, p.IPPolicy, resolver, p.IsPrivateLab, p.LabEndpoints)
	if err != nil {
		return CanonicalTarget{}, err
	}
	if p.Mode == EgressModePublicHTTPS && canon.Scheme != "https" {
		return CanonicalTarget{}, NewStagePolicyError(StageRedirect, KindRedirectBlocked, "REDIRECT_PROTOCOL_DOWNGRADE", "redirect cannot downgrade HTTPS target to non-HTTPS protocol", ErrRedirectBlocked)
	}
	if len(p.AllowedHosts) > 0 && !p.IsHostAllowed(canon.Host, canon.Port) {
		return CanonicalTarget{}, NewStagePolicyError(StageRedirect, KindRedirectBlocked, "REDIRECT_HOST_NOT_ALLOWLISTED", "redirect destination host is not in the configured egress allowlist", ErrRedirectBlocked)
	}
	return canon, nil
}

// TransportProxyFunc returns the proxy selector for http.Transport.
// It fails closed when RequireProxy is true without a valid ProxyURL, and returns nil
// when direct IP-pinned dialing is permitted (never reading ambient HTTP_PROXY env vars).
func (p EgressPolicy) TransportProxyFunc() (func(*http.Request) (*url.URL, error), error) {
	if p.ProxyURL != nil {
		return http.ProxyURL(p.ProxyURL), nil
	}
	if p.RequireProxy {
		return nil, NewStagePolicyError(StageProxyPolicy, KindInvalidURL, "PROXY_REQUIRED", "outbound egress requires an explicit proxy URL; direct outbound connections are prohibited", ErrInvalidURL)
	}
	return nil, nil
}

// DialPinned resolves, validates all DNS A/AAAA records, and connects to a pinned IP under this policy.
func (p EgressPolicy) DialPinned(ctx context.Context, resolver Resolver, network, addr string) (net.Conn, netip.Addr, uint16, error) {
	if p.RequireProxy {
		return nil, netip.Addr{}, 0, NewStagePolicyError(StageProxyPolicy, KindDialFailed, "DIRECT_DIAL_BLOCKED_PROXY_ONLY", "direct outbound dialing is prohibited under proxy-only egress policy", ErrDialFailed)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, netip.Addr{}, 0, NewStagePolicyError(StageHostname, KindInvalidHostname, "INVALID_DIAL_ADDRESS", "malformed dial address", ErrInvalidHostname)
	}
	p64, pErr := strconv.ParseUint(portStr, 10, 16)
	if pErr != nil || p64 == 0 {
		return nil, netip.Addr{}, 0, NewStagePolicyError(StagePort, KindForbiddenPort, "INVALID_DIAL_PORT", "invalid dial TCP port", ErrForbiddenPort)
	}
	if len(p.AllowedHosts) > 0 && !p.IsHostAllowed(host, uint16(p64)) {
		return nil, netip.Addr{}, 0, NewStagePolicyError(StageHostname, KindInvalidHostname, "HOST_NOT_ALLOWLISTED", "destination host is not in the configured egress allowlist", ErrInvalidHostname)
	}
	return DialPinned(ctx, PinnedDialConfig{
		Policy:          p.IPPolicy,
		Resolver:        resolver,
		IsPrivateLab:    p.IsPrivateLab,
		LabEndpoints:    p.LabEndpoints,
		ExactPrivateLab: p.IsPrivateLab,
		DialTimeout:     p.DialTimeout,
	}, network, addr)
}

func parseAllowedHostEntries(raw []string, policy IPPolicy, isPrivateLab bool) ([]AllowedHostEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	entries := make([]AllowedHostEntry, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.ToLower(strings.TrimSpace(item))
		if trimmed == "" || strings.ContainsAny(trimmed, "/@?#\\") {
			return nil, NewStagePolicyError(StageHostname, KindInvalidHostname, "INVALID_ALLOWLIST_HOST", "allowlisted host entry is malformed", ErrInvalidHostname)
		}
		var hostPart string
		var port uint16
		var hasPort bool
		switch {
		case strings.HasPrefix(trimmed, "["):
			if strings.HasSuffix(trimmed, "]") {
				hostPart = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
			} else {
				h, pStr, err := net.SplitHostPort(trimmed)
				if err != nil {
					return nil, NewStagePolicyError(StageHostname, KindInvalidHostname, "INVALID_ALLOWLIST_HOST", "allowlisted IPv6 host entry is malformed", ErrInvalidHostname)
				}
				p64, pErr := strconv.ParseUint(pStr, 10, 16)
				if pErr != nil || p64 == 0 {
					return nil, NewStagePolicyError(StagePort, KindForbiddenPort, "INVALID_ALLOWLIST_PORT", "allowlisted port must be between 1 and 65535", ErrForbiddenPort)
				}
				if err := policy.ValidatePort(uint16(p64)); err != nil {
					return nil, err
				}
				hostPart = h
				port = uint16(p64)
				hasPort = true
			}
		case strings.Count(trimmed, ":") == 1:
			h, pStr, err := net.SplitHostPort(trimmed)
			if err != nil {
				return nil, NewStagePolicyError(StageHostname, KindInvalidHostname, "INVALID_ALLOWLIST_HOST", "allowlisted host:port entry is malformed", ErrInvalidHostname)
			}
			p64, pErr := strconv.ParseUint(pStr, 10, 16)
			if pErr != nil || p64 == 0 {
				return nil, NewStagePolicyError(StagePort, KindForbiddenPort, "INVALID_ALLOWLIST_PORT", "allowlisted port must be between 1 and 65535", ErrForbiddenPort)
			}
			if err := policy.ValidatePort(uint16(p64)); err != nil {
				return nil, err
			}
			hostPart = h
			port = uint16(p64)
			hasPort = true
		default:
			hostPart = trimmed
		}

		var normHost string
		if addr, err := netip.ParseAddr(hostPart); err == nil {
			if !isPrivateLab {
				if err := policy.ValidatePublicIP(addr); err != nil {
					return nil, err
				}
			} else if err := policy.ValidatePrivateLabIP(addr.Unmap()); err != nil {
				return nil, err
			}
			normHost = addr.Unmap().String()
		} else {
			nh, err := ValidateAndNormalizeHostname(hostPart, isPrivateLab)
			if err != nil {
				return nil, err
			}
			normHost = nh
		}
		entries = append(entries, AllowedHostEntry{Host: normHost, Port: port, HasPort: hasPort})
	}
	return entries, nil
}

// ProviderEndpointSpec declares a configurable AI or external API provider endpoint
// without requiring changes to the central EgressPolicy implementation.
type ProviderEndpointSpec struct {
	ID           string
	BaseURL      string
	AllowedHosts []string
}

// RegisteredProvider holds the validated, normalized configuration for a registered provider.
type RegisteredProvider struct {
	ID           string
	Target       CanonicalTarget
	AllowedHosts []string
}

// ProviderRegistry stores configuration-registered provider endpoints validated against a central EgressPolicy.
type ProviderRegistry struct {
	mu        sync.RWMutex
	policy    EgressPolicy
	providers map[string]RegisteredProvider
}

// NewProviderRegistry constructs a configuration-driven ProviderRegistry backed by policy
// and registers any initial specs.
func NewProviderRegistry(policy EgressPolicy, specs ...ProviderEndpointSpec) (*ProviderRegistry, error) {
	if policy.Mode == "" {
		var err error
		policy, err = NewEgressPolicy(EgressPolicyConfig{
			Mode:         EgressModePublicHTTPS,
			IPPolicy:     policy.IPPolicy,
			ProxyURL:     "",
			RequireProxy: policy.RequireProxy,
		})
		if err != nil {
			return nil, err
		}
	}
	reg := &ProviderRegistry{
		policy:    policy,
		providers: make(map[string]RegisteredProvider, len(specs)),
	}
	for _, spec := range specs {
		if err := reg.Register(spec); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// Register validates spec against the central EgressPolicy and registers the provider without
// modifying EgressPolicy code or hardcoding provider IPs.
func (r *ProviderRegistry) Register(spec ProviderEndpointSpec) error {
	id := strings.ToLower(strings.TrimSpace(spec.ID))
	if id == "" {
		return NewStagePolicyError(StageHostname, KindInvalidHostname, "PROVIDER_ID_REQUIRED", "provider ID is required", ErrInvalidHostname)
	}
	canon, err := r.policy.ValidateURL(spec.BaseURL)
	if err != nil {
		return err
	}
	allowHosts := spec.AllowedHosts
	if len(allowHosts) == 0 {
		allowHosts = []string{canon.Host}
	}
	entries, err := parseAllowedHostEntries(allowHosts, r.policy.IPPolicy, r.policy.IsPrivateLab)
	if err != nil {
		return err
	}
	normHosts := make([]string, 0, len(entries))
	for _, e := range entries {
		normHosts = append(normHosts, e.Host)
	}
	if !slices.Contains(normHosts, canon.Host) {
		return NewStagePolicyError(StageHostname, KindInvalidHostname, "PROVIDER_HOST_MISMATCH", "provider base URL host must match its configured allowed_hosts", ErrInvalidHostname)
	}

	r.mu.Lock()
	r.providers[id] = RegisteredProvider{
		ID:           id,
		Target:       canon,
		AllowedHosts: normHosts,
	}
	r.mu.Unlock()
	return nil
}

// Lookup returns a registered provider by ID.
func (r *ProviderRegistry) Lookup(id string) (RegisteredProvider, bool) {
	r.mu.RLock()
	p, ok := r.providers[strings.ToLower(strings.TrimSpace(id))]
	r.mu.RUnlock()
	return p, ok
}

// PolicyForProvider returns an EgressPolicy scoped to the registered provider's allowlisted hosts.
func (r *ProviderRegistry) PolicyForProvider(id string) (EgressPolicy, bool, error) {
	prov, ok := r.Lookup(id)
	if !ok {
		return EgressPolicy{}, false, nil
	}
	var proxyRaw string
	if r.policy.ProxyURL != nil {
		proxyRaw = r.policy.ProxyURL.String()
	}
	pol, err := NewEgressPolicy(EgressPolicyConfig{
		Mode:         r.policy.Mode,
		IPPolicy:     r.policy.IPPolicy,
		AllowedHosts: prov.AllowedHosts,
		IsPrivateLab: r.policy.IsPrivateLab,
		LabEndpoints: r.policy.LabEndpoints,
		ProxyURL:     proxyRaw,
		RequireProxy: r.policy.RequireProxy,
		MaxRedirects: r.policy.MaxRedirects,
		DialTimeout:  r.policy.DialTimeout,
	})
	if err != nil {
		return EgressPolicy{}, true, err
	}
	return pol, true, nil
}
