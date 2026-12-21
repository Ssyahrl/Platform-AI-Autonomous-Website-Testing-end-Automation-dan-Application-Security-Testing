package ssrf

import (
	"net/netip"

	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

const (
	// DefaultLabSubnetCIDR is the baseline Docker subnet for sentriq-lab-targets.
	DefaultLabSubnetCIDR = sharedssrf.DefaultLabSubnetCIDR
	// DefaultWorkerInternalSubnetCIDR is the baseline Docker subnet for sentriq-worker-internal.
	DefaultWorkerInternalSubnetCIDR = sharedssrf.DefaultWorkerInternalSubnetCIDR
	// DefaultEgressExternalSubnetCIDR is the baseline Docker subnet for sentriq-egress-external.
	DefaultEgressExternalSubnetCIDR = sharedssrf.DefaultEgressExternalSubnetCIDR
)

// LabEndpoint defines an explicitly registered Authorized Lab Target tuple.
type LabEndpoint = sharedssrf.LabEndpoint

// IPPolicy enforces explicit allow/deny CIDR and port rules for public and private lab targets.
type IPPolicy = sharedssrf.IPPolicy

// IPClass categorizes an IP address according to IANA IPv4/IPv6 registries.
type IPClass = sharedssrf.IPClass

// IPClassification holds the normalized result of centralized IPv4/IPv6 classification.
type IPClassification = sharedssrf.IPClassification

// EgressMode selects the destination security posture enforced by an EgressPolicy.
type EgressMode = sharedssrf.EgressMode

// EgressPolicyConfig configures a provider-agnostic EgressPolicy.
type EgressPolicyConfig = sharedssrf.EgressPolicyConfig

// EgressPolicy enforces centralized URL, hostname-allowlist, DNS, IP-classification,
// redirect, and proxy-only egress rules independently of any specific AI provider.
type EgressPolicy = sharedssrf.EgressPolicy

// ProviderEndpointSpec declares a configurable AI or external API provider endpoint.
type ProviderEndpointSpec = sharedssrf.ProviderEndpointSpec

// RegisteredProvider holds the validated configuration for a registered provider.
type RegisteredProvider = sharedssrf.RegisteredProvider

// ProviderRegistry stores configuration-registered provider endpoints.
type ProviderRegistry = sharedssrf.ProviderRegistry

const (
	// IPClassInvalid indicates an invalid address or non-empty zone ID.
	IPClassInvalid = sharedssrf.IPClassInvalid
	// IPClassPublicUnicast indicates a globally routable public unicast IPv4/IPv6 address.
	IPClassPublicUnicast = sharedssrf.IPClassPublicUnicast
	// IPClassPrivate indicates RFC 1918, CGNAT, or IPv6 ULA addresses.
	IPClassPrivate = sharedssrf.IPClassPrivate
	// IPClassLoopback indicates 127.0.0.0/8 or ::1/128.
	IPClassLoopback = sharedssrf.IPClassLoopback
	// IPClassLinkLocal indicates 169.254.0.0/16 or fe80::/10.
	IPClassLinkLocal = sharedssrf.IPClassLinkLocal
	// IPClassMulticast indicates 224.0.0.0/4 or ff00::/8.
	IPClassMulticast = sharedssrf.IPClassMulticast
	// IPClassUnspecified indicates 0.0.0.0/8 or ::/128.
	IPClassUnspecified = sharedssrf.IPClassUnspecified
	// IPClassSpecialReserved indicates non-globally-routable IANA special-purpose ranges.
	IPClassSpecialReserved = sharedssrf.IPClassSpecialReserved

	// EgressModePublicHTTPS enforces HTTPS-only public IPv4/IPv6 destinations.
	EgressModePublicHTTPS = sharedssrf.EgressModePublicHTTPS
	// EgressModePublicWeb enforces HTTP/HTTPS public IPv4/IPv6 destinations.
	EgressModePublicWeb = sharedssrf.EgressModePublicWeb
	// EgressModePrivateLab enforces explicit registered lab endpoint pinning.
	EgressModePrivateLab = sharedssrf.EgressModePrivateLab
)

// DefaultForbiddenPorts blocks SENTRIQ Control Plane, DB, Ollama, Docker daemon, proxy, and infra ports.
var DefaultForbiddenPorts = sharedssrf.DefaultForbiddenPorts

// NewIPPolicy constructs a validated IPPolicy from configured lab and worker-internal CIDRs.
func NewIPPolicy(labCIDR, workerInternalCIDR string) (IPPolicy, error) {
	return sharedssrf.NewIPPolicy(labCIDR, workerInternalCIDR)
}

// ClassifyIP performs centralized IPv4/IPv6 address classification.
func ClassifyIP(addr netip.Addr) IPClassification {
	return sharedssrf.ClassifyIP(addr)
}

// NewEgressPolicy constructs and validates a provider-agnostic EgressPolicy.
func NewEgressPolicy(cfg EgressPolicyConfig) (EgressPolicy, error) {
	return sharedssrf.NewEgressPolicy(cfg)
}

// NewProviderRegistry constructs a configuration-driven ProviderRegistry backed by policy.
func NewProviderRegistry(policy EgressPolicy, specs ...ProviderEndpointSpec) (*ProviderRegistry, error) {
	return sharedssrf.NewProviderRegistry(policy, specs...)
}
