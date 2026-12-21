package ssrf

import (
	"context"
	"net/netip"

	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

// Resolver abstracts DNS A/AAAA lookups so callers and tests can enforce
// deterministic resolution without unguarded OS dialer lookups.
type Resolver = sharedssrf.Resolver

// StdResolver uses Go's standard net.Resolver for live DNS lookups.
type StdResolver = sharedssrf.StdResolver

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
	return sharedssrf.ResolveAndValidateHost(ctx, resolver, policy, host, port, isPrivateLab, labEndpoints)
}
