package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// PinnedDialConfig configures DNS resolution + IP-pinned TCP dialing with net.Dialer.Control.
type PinnedDialConfig struct {
	Policy          IPPolicy
	Resolver        Resolver
	IsPrivateLab    bool
	LabEndpoints    []LabEndpoint
	ExactPrivateLab bool
	DialTimeout     time.Duration
	DialRawForTest  func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
}

// DialPinned resolves addr's host via cfg.Resolver, validates ALL returned A/AAAA records,
// dials directly to a validated IP literal (preventing DNS rebinding), and re-verifies the
// socket address inside net.Dialer.Control right before connect(). Returns the established
// connection alongside the actual pinned IP and port.
func DialPinned(ctx context.Context, cfg PinnedDialConfig, network, addr string) (net.Conn, netip.Addr, uint16, error) {
	if cfg.Resolver == nil {
		cfg.Resolver = StdResolver{}
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, netip.Addr{}, 0, NewPolicyError(KindInvalidHostname, "INVALID_DIAL_ADDRESS", "malformed dial address", ErrInvalidHostname)
	}
	p64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p64 == 0 {
		return nil, netip.Addr{}, 0, NewPolicyError(KindForbiddenPort, "INVALID_DIAL_PORT", "invalid dial TCP port", ErrForbiddenPort)
	}
	port := uint16(p64)

	pinnedIPs, err := ResolveAndValidateHostMode(
		ctx,
		cfg.Resolver,
		cfg.Policy,
		host,
		port,
		cfg.IsPrivateLab,
		cfg.LabEndpoints,
		cfg.ExactPrivateLab,
	)
	if err != nil {
		return nil, netip.Addr{}, 0, err
	}

	baseDialer := &net.Dialer{
		Timeout: cfg.DialTimeout,
		Control: func(_ string, socketAddr string, _ syscall.RawConn) error {
			return VerifySocketAddr(socketAddr, host, cfg.Policy, cfg.IsPrivateLab, cfg.LabEndpoints, cfg.ExactPrivateLab)
		},
	}

	orderedIPs := interleaveByFamily(pinnedIPs)
	var lastErr error
	for _, ip := range orderedIPs {
		dialTarget := net.JoinHostPort(ip.String(), portStr)
		var (
			conn    net.Conn
			dialErr error
		)
		if cfg.DialRawForTest != nil {
			conn, dialErr = cfg.DialRawForTest(ctx, network, dialTarget)
		} else {
			conn, dialErr = baseDialer.DialContext(ctx, network, dialTarget)
		}
		if dialErr == nil {
			return conn, ip, port, nil
		}
		lastErr = dialErr
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, netip.Addr{}, 0, NewStagePolicyError(StageSocketConnect, KindTimeout, "DIAL_TIMEOUT", "connection to validated target timed out", ErrTimeout)
		}
	}

	var polErr *PolicyError
	if errors.As(lastErr, &polErr) {
		return nil, netip.Addr{}, 0, polErr.WithStage(StageSocketConnect)
	}
	var netErr net.Error
	if errors.As(lastErr, &netErr) && netErr.Timeout() {
		return nil, netip.Addr{}, 0, NewStagePolicyError(StageSocketConnect, KindTimeout, "DIAL_TIMEOUT", "connection to validated target timed out", ErrTimeout)
	}
	return nil, netip.Addr{}, 0, NewStagePolicyError(StageSocketConnect, KindDialFailed, "DIAL_FAILED", "failed to establish TCP connection to validated target", ErrDialFailed)
}

func interleaveByFamily(addrs []netip.Addr) []netip.Addr {
	if len(addrs) <= 2 {
		return addrs
	}
	var primary, secondary []netip.Addr
	firstIsV6 := addrs[0].Is6()
	for _, a := range addrs {
		if a.Is6() == firstIsV6 {
			primary = append(primary, a)
		} else {
			secondary = append(secondary, a)
		}
	}
	if len(secondary) == 0 {
		return addrs
	}
	out := make([]netip.Addr, 0, len(addrs))
	for i := 0; i < len(primary) || i < len(secondary); i++ {
		if i < len(primary) {
			out = append(out, primary[i])
		}
		if i < len(secondary) {
			out = append(out, secondary[i])
		}
	}
	return out
}

// VerifySocketAddr validates a raw socket destination "ip:port" at connect()-time inside net.Dialer.Control.
func VerifySocketAddr(
	socketAddr string,
	expectedHost string,
	policy IPPolicy,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
	exactPrivateLab bool,
) error {
	ipStr, sockPortStr, splitErr := net.SplitHostPort(socketAddr)
	if splitErr != nil {
		return NewStagePolicyError(StageSocketConnect, KindForbiddenIP, "INVALID_SOCKET_ADDR", "malformed destination socket address", ErrForbiddenIP)
	}
	parsedIP, parseErr := netip.ParseAddr(ipStr)
	if parseErr != nil {
		return NewStagePolicyError(StageSocketConnect, KindForbiddenIP, "INVALID_SOCKET_IP", "malformed destination socket IP", ErrForbiddenIP)
	}
	if parsedIP.Zone() != "" {
		return NewStagePolicyError(StageSocketConnect, KindForbiddenIP, "FORBIDDEN_IP_ZONE", "destination socket IP must not contain a zone identifier", ErrForbiddenIP)
	}
	sp64, spErr := strconv.ParseUint(sockPortStr, 10, 16)
	if spErr != nil || sp64 == 0 {
		return NewStagePolicyError(StageSocketConnect, KindForbiddenPort, "INVALID_SOCKET_PORT", "malformed destination socket port", ErrForbiddenPort)
	}
	port := uint16(sp64)
	if portErr := policy.ValidatePort(port); portErr != nil {
		var polErr *PolicyError
		if errors.As(portErr, &polErr) {
			return polErr.WithStage(StageSocketConnect)
		}
		return portErr
	}
	unmapped := parsedIP.Unmap()
	var err error
	if exactPrivateLab && isPrivateLab {
		err = policy.ValidateExactLabEndpoint(expectedHost, parsedIP, port, labEndpoints)
	} else {
		err = ValidateResolvedIP(unmapped, expectedHost, port, policy, isPrivateLab, labEndpoints)
	}
	if err != nil {
		var polErr *PolicyError
		if errors.As(err, &polErr) {
			return polErr.WithStage(StageSocketConnect)
		}
		return err
	}
	return nil
}

// ValidateRedirectHop enforces redirect hop limit, HTTPS downgrade prevention, URL syntax, and destination IP policy.
func ValidateRedirectHop(
	ctx context.Context,
	initialScheme string,
	nextURL string,
	hopCount int,
	maxRedirects int,
	policy IPPolicy,
	resolver Resolver,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
) (CanonicalTarget, error) {
	if hopCount > maxRedirects {
		return CanonicalTarget{}, NewStagePolicyError(
			StageRedirect,
			KindRedirectBlocked,
			"REDIRECT_LIMIT_EXCEEDED",
			fmt.Sprintf("redirect chain exceeded maximum of %d hops", maxRedirects),
			ErrRedirectBlocked,
		)
	}
	if strings.TrimSpace(nextURL) == "" {
		return CanonicalTarget{}, NewStagePolicyError(StageRedirect, KindRedirectBlocked, "MISSING_REDIRECT_URL", "redirect destination URL is missing", ErrRedirectBlocked)
	}
	canon, err := ValidateWebsiteURL(nextURL, policy, isPrivateLab, labEndpoints)
	if err != nil {
		return CanonicalTarget{}, NewStagePolicyError(
			StageRedirect,
			KindRedirectBlocked,
			"REDIRECT_POLICY_VIOLATION",
			fmt.Sprintf("redirect destination blocked: %s", err.Error()),
			errors.Join(ErrRedirectBlocked, err),
		)
	}
	if strings.EqualFold(strings.TrimSpace(initialScheme), "https") && !strings.EqualFold(canon.Scheme, "https") {
		return CanonicalTarget{}, NewStagePolicyError(
			StageRedirect,
			KindRedirectBlocked,
			"REDIRECT_PROTOCOL_DOWNGRADE",
			"redirect cannot downgrade HTTPS target to non-HTTPS protocol",
			ErrRedirectBlocked,
		)
	}
	if _, err := ResolveAndValidateHost(ctx, resolver, policy, canon.Host, canon.Port, isPrivateLab, labEndpoints); err != nil {
		return CanonicalTarget{}, NewStagePolicyError(
			StageRedirect,
			KindRedirectBlocked,
			"REDIRECT_DNS_BLOCKED",
			fmt.Sprintf("redirect destination IP blocked: %s", err.Error()),
			errors.Join(ErrRedirectBlocked, err),
		)
	}
	return canon, nil
}

// BuildHTTPCheckRedirect adapts ValidateRedirectHop into http.Client.CheckRedirect.
func BuildHTTPCheckRedirect(
	maxRedirects int,
	policy IPPolicy,
	resolver Resolver,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req == nil || req.URL == nil {
			return NewPolicyError(KindRedirectBlocked, "MISSING_REDIRECT_URL", "redirect destination URL is missing", ErrRedirectBlocked)
		}
		initialScheme := ""
		if len(via) > 0 && via[0].URL != nil {
			initialScheme = via[0].URL.Scheme
		}
		_, err := ValidateRedirectHop(req.Context(), initialScheme, req.URL.String(), len(via), maxRedirects, policy, resolver, isPrivateLab, labEndpoints)
		return err
	}
}
