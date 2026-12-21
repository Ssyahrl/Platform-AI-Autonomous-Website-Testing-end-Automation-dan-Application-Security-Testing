package ssrf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// Resolver abstracts DNS A/AAAA lookups so callers and tests can enforce
// deterministic resolution without unguarded OS dialer lookups.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// StdResolver uses Go's standard net.Resolver for live DNS lookups.
type StdResolver struct {
	Inner *net.Resolver
}

// LookupNetIP resolves host using Inner (or net.DefaultResolver when nil).
func (r StdResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	inner := r.Inner
	if inner == nil {
		inner = net.DefaultResolver
	}
	return inner.LookupNetIP(ctx, network, host)
}

// ResolveAndValidateHost resolves host via resolver (never trusting stale/cached
// results across calls), checks EVERY returned A and AAAA address against policy,
// and returns the validated unmapped addresses. If even a single resolved IP is
// forbidden, the entire host is rejected.
func ResolveAndValidateHost(
	ctx context.Context,
	resolver Resolver,
	policy IPPolicy,
	host string,
	port uint16,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
) ([]netip.Addr, error) {
	return ResolveAndValidateHostMode(ctx, resolver, policy, host, port, isPrivateLab, labEndpoints, false)
}

// ResolveAndValidateHostMode behaves like ResolveAndValidateHost, and when exactPrivateLab is true
// requires exact (host, ip, port) matching for Authorized Lab Targets (never falling back to IP-only match).
func ResolveAndValidateHostMode(
	ctx context.Context,
	resolver Resolver,
	policy IPPolicy,
	host string,
	port uint16,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
	exactPrivateLab bool,
) ([]netip.Addr, error) {
	if resolver == nil {
		resolver = StdResolver{}
	}

	if err := policy.ValidatePort(port); err != nil {
		return nil, err
	}

	// Literal IP hosts are verified directly without DNS lookup.
	if literal, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		if literal.Zone() != "" {
			return nil, NewStagePolicyError(StageIPClassification, KindForbiddenIP, "FORBIDDEN_IP_ZONE", "destination IP address must not contain a network zone identifier", ErrForbiddenIP)
		}
		unmapped := literal.Unmap()
		if exactPrivateLab && isPrivateLab {
			if err := policy.ValidateExactLabEndpoint(host, literal, port, labEndpoints); err != nil {
				return nil, err
			}
			return []netip.Addr{unmapped}, nil
		}
		if err := ValidateResolvedIP(unmapped, host, port, policy, isPrivateLab, labEndpoints); err != nil {
			return nil, err
		}
		return []netip.Addr{unmapped}, nil
	}

	if isPrivateLab {
		pinned, err := resolvePrivateLabHost(host, port, policy, labEndpoints, exactPrivateLab)
		if err != nil {
			return nil, err
		}
		return pinned, nil
	}

	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, NewStagePolicyError(StageDNSResolution, KindTimeout, "DNS_TIMEOUT", "DNS lookup timed out", ErrTimeout)
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, NewStagePolicyError(StageDNSResolution, KindTimeout, "DNS_TIMEOUT", "DNS lookup timed out", ErrTimeout)
		}
		return nil, NewStagePolicyError(StageDNSResolution, KindDNSResolution, "DNS_LOOKUP_FAILED", "hostname could not be resolved", ErrDNSResolution)
	}
	if len(addrs) == 0 {
		return nil, NewStagePolicyError(StageDNSResolution, KindDNSResolution, "DNS_NO_RECORDS", "DNS lookup returned no IP addresses", ErrDNSResolution)
	}

	validated := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	var firstReject *PolicyError
	for _, rawAddr := range addrs {
		if rawAddr.Zone() != "" {
			if firstReject == nil {
				firstReject = NewStagePolicyError(StageDNSResolution, KindForbiddenIP, "FORBIDDEN_IP_ZONE", "DNS lookup returned an IP address with a prohibited zone identifier", ErrForbiddenIP)
			}
			continue
		}
		unmapped := rawAddr.Unmap()
		if err := policy.ValidatePublicIP(unmapped); err != nil {
			if firstReject == nil {
				var polErr *PolicyError
				if errors.As(err, &polErr) {
					firstReject = polErr.WithStage(StageDNSResolution)
				} else {
					firstReject = NewStagePolicyError(StageDNSResolution, KindForbiddenIP, "FORBIDDEN_DNS_IP", "DNS lookup returned a prohibited destination IP address", ErrForbiddenIP)
				}
			}
			continue
		}
		if _, ok := seen[unmapped]; !ok {
			seen[unmapped] = struct{}{}
			validated = append(validated, unmapped)
		}
	}
	if firstReject != nil {
		// Fail-closed: if any record in a mixed A/AAAA response is prohibited, reject the entire response.
		if len(validated) > 0 {
			return nil, NewStagePolicyError(
				StageDNSResolution,
				KindForbiddenIP,
				"DNS_MIXED_FORBIDDEN_IP",
				"DNS lookup returned a mixed response containing a prohibited destination IP address",
				ErrForbiddenIP,
			)
		}
		return nil, firstReject
	}
	return validated, nil
}

func resolvePrivateLabHost(host string, port uint16, policy IPPolicy, labEndpoints []LabEndpoint, exact bool) ([]netip.Addr, error) {
	if len(labEndpoints) == 0 {
		return nil, NewPolicyError(KindPrivateLabPolicy, "LAB_ENDPOINTS_REQUIRED", "private lab target requires registered endpoints", ErrPrivateLabPolicy)
	}

	var out []netip.Addr
	for _, ep := range labEndpoints {
		if !strings.EqualFold(ep.Host, host) || ep.Port != port {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(ep.IP))
		if err != nil {
			return nil, NewPolicyError(KindPrivateLabPolicy, "INVALID_LAB_IP", "registered private lab endpoint contains invalid IP", ErrPrivateLabPolicy)
		}
		if exact {
			if err := policy.ValidateExactLabEndpoint(host, addr, port, labEndpoints); err != nil {
				return nil, err
			}
		} else if err := policy.ValidatePrivateLabIP(addr); err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, NewPolicyError(KindPrivateLabPolicy, "LAB_HOST_PORT_UNREGISTERED", "target host and port do not match any registered private_lab_endpoints entry", ErrPrivateLabPolicy)
	}
	return out, nil
}

// ValidateResolvedIP validates a single resolved/socket destination IP against public or private lab policy.
func ValidateResolvedIP(
	unmapped netip.Addr,
	host string,
	port uint16,
	policy IPPolicy,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
) error {
	if !isPrivateLab {
		return policy.ValidatePublicIP(unmapped)
	}
	if err := policy.ValidatePrivateLabIP(unmapped); err != nil {
		return err
	}
	for _, ep := range labEndpoints {
		if ep.IP == unmapped.String() && ep.Port == port && (ep.Host == "" || strings.EqualFold(ep.Host, host) || host == ep.IP) {
			return nil
		}
	}
	return NewPolicyError(KindPrivateLabPolicy, "LAB_IP_PORT_UNREGISTERED", "private lab IP and port do not match registered private_lab_endpoints", ErrPrivateLabPolicy)
}
