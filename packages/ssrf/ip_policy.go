package ssrf

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const (
	// DefaultLabSubnetCIDR is the baseline Docker subnet for sentriq-lab-targets.
	DefaultLabSubnetCIDR = "172.29.0.0/24"
	// DefaultWorkerInternalSubnetCIDR is the baseline Docker subnet for sentriq-worker-internal.
	DefaultWorkerInternalSubnetCIDR = "172.28.0.0/24"
	// DefaultEgressExternalSubnetCIDR is the baseline Docker subnet for sentriq-egress-external.
	DefaultEgressExternalSubnetCIDR = "172.30.0.0/24"
)

// LabEndpoint defines an explicitly registered Authorized Lab Target tuple.
type LabEndpoint struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// IPPolicy enforces explicit allow/deny CIDR and port rules for public and private lab targets.
type IPPolicy struct {
	LabSubnet            netip.Prefix
	WorkerInternalSubnet netip.Prefix
	EgressExternalSubnet netip.Prefix
	ForbiddenPorts       []uint16
}

// IPClass categorizes an IP address according to IANA IPv4/IPv6 registries.
type IPClass string

const (
	// IPClassInvalid indicates an invalid address or an address with a non-empty IPv6 zone ID.
	IPClassInvalid IPClass = "invalid"
	// IPClassPublicUnicast indicates a globally routable public unicast IPv4/IPv6 address (or NAT64 wrapping a public IPv4).
	IPClassPublicUnicast IPClass = "public_unicast"
	// IPClassPrivate indicates RFC 1918, RFC 6598 CGNAT, or RFC 4193 IPv6 Unique Local addresses.
	IPClassPrivate IPClass = "private"
	// IPClassLoopback indicates 127.0.0.0/8 or ::1/128.
	IPClassLoopback IPClass = "loopback"
	// IPClassLinkLocal indicates 169.254.0.0/16 (including cloud IMDS) or fe80::/10.
	IPClassLinkLocal IPClass = "link_local"
	// IPClassMulticast indicates 224.0.0.0/4 or ff00::/8.
	IPClassMulticast IPClass = "multicast"
	// IPClassUnspecified indicates 0.0.0.0/8 or ::/128.
	IPClassUnspecified IPClass = "unspecified"
	// IPClassSpecialReserved indicates non-globally-routable IANA special-purpose, documentation, tunnel, or reserved ranges.
	IPClassSpecialReserved IPClass = "special_reserved"
)

// IPClassification holds the normalized result of centralized IPv4/IPv6 classification.
type IPClassification struct {
	Class        IPClass
	Normalized   netip.Addr
	IsIPv6       bool
	IsNAT64      bool
	EmbeddedIPv4 netip.Addr
	ReasonCode   string
	Message      string
}

var (
	// Explicit IPv4 special-purpose/non-global ranges (IANA IPv4 Special-Purpose Address Registry).
	ipv4UnspecifiedPrefix = netip.MustParsePrefix("0.0.0.0/8")
	ipv4LoopbackPrefix    = netip.MustParsePrefix("127.0.0.0/8")
	ipv4LinkLocalPrefix   = netip.MustParsePrefix("169.254.0.0/16")
	ipv4MulticastPrefix   = netip.MustParsePrefix("224.0.0.0/4")
	ipv4PrivatePrefixes   = mustParsePrefixes(
		"10.0.0.0/8",     // RFC 1918 Class A private
		"100.64.0.0/10",  // RFC 6598 Shared Address Space / CGNAT
		"172.16.0.0/12",  // RFC 1918 Class B private
		"192.168.0.0/16", // RFC 1918 Class C private
	)
	ipv4SpecialReservedPrefixes = mustParsePrefixes(
		"192.0.0.0/24",    // RFC 6890 IETF Protocol Assignments
		"192.0.2.0/24",    // RFC 5737 TEST-NET-1 Documentation
		"192.88.99.0/24",  // RFC 7526 Deprecated 6to4 Relay Anycast
		"198.18.0.0/15",   // RFC 2544 Benchmarking / Network Interconnect
		"198.51.100.0/24", // RFC 5737 TEST-NET-2 Documentation
		"203.0.113.0/24",  // RFC 5737 TEST-NET-3 Documentation
		"240.0.0.0/4",     // RFC 1112 Reserved / Future use + 255.255.255.255/32 broadcast
	)

	// Explicit IPv6 special-purpose/non-global ranges (IANA IPv6 Special-Purpose Address Registry).
	ipv6UnspecifiedPrefix       = netip.MustParsePrefix("::/128")
	ipv6LoopbackPrefix          = netip.MustParsePrefix("::1/128")
	ipv6LinkLocalPrefix         = netip.MustParsePrefix("fe80::/10")
	ipv6MulticastPrefix         = netip.MustParsePrefix("ff00::/8")
	ipv6UniqueLocalPrefix       = netip.MustParsePrefix("fc00::/7")
	ipv6AWSMetadataPrefix       = netip.MustParsePrefix("fd00:ec2::254/128")
	ipv6NAT64WellKnownPrefix    = netip.MustParsePrefix("64:ff9b::/96")
	ipv6GlobalUnicastPrefix     = netip.MustParsePrefix("2000::/3")
	ipv6SpecialReservedPrefixes = mustParsePrefixes(
		"::/96",           // Deprecated IPv4-compatible IPv6 (checked after ::/128 and ::1/128)
		"::ffff:0:0:0/96", // RFC 2765 / RFC 6052 SIIT IPv4-translated
		"64:ff9b:1::/48",  // RFC 8215 NAT64 local-use
		"100::/64",        // RFC 6666 Discard-Only
		"100:0:0:1::/64",  // RFC 9780 Dummy IPv6 Prefix
		"5f00::/16",       // RFC 9602 SRv6 SIDs
		"2001::/32",       // RFC 4380 / RFC 8190 Teredo tunneling
		"2001:2::/48",     // RFC 5180 Benchmarking
		"2001:10::/28",    // RFC 4843 Deprecated ORCHID
		"2001:20::/28",    // RFC 7343 ORCHIDv2 overlay identifiers
		"2001:db8::/32",   // RFC 3849 Documentation
		"2002::/16",       // RFC 3056 / RFC 7526 Deprecated 6to4 tunneling
		"3fff::/20",       // RFC 9637 Documentation
		"fec0::/10",       // RFC 3879 Deprecated Site-Local
	)

	// DefaultForbiddenPorts blocks SENTRIQ Control Plane, DB, Ollama, Docker daemon, proxy, and infra ports.
	DefaultForbiddenPorts = []uint16{
		22,    // SSH
		2375,  // Docker daemon plaintext API
		2376,  // Docker daemon TLS API
		3128,  // Controlled Egress Proxy internal listener
		3129,  // Controlled Egress Proxy admin listener
		5432,  // PostgreSQL host
		5433,  // PostgreSQL dev container
		6379,  // Redis
		8090,  // SENTRIQ Control Plane HTTP API
		11434, // Ollama inference runtime
	}
)

// ClassifyIP performs centralized, binary CIDR-based classification of any IPv4 or IPv6
// address against IANA special-purpose registries. IPv4-mapped IPv6 addresses are unmapped
// before classification, zone IDs are rejected, and RFC 6052 Well-Known NAT64 addresses
// (64:ff9b::/96) are classified strictly by their embedded 32-bit IPv4 address.
func ClassifyIP(addr netip.Addr) IPClassification {
	if !addr.IsValid() {
		return IPClassification{
			Class:      IPClassInvalid,
			ReasonCode: "INVALID_IP",
			Message:    "invalid IP address",
		}
	}
	if addr.Zone() != "" {
		return IPClassification{
			Class:      IPClassInvalid,
			IsIPv6:     addr.Is6(),
			ReasonCode: "FORBIDDEN_IP_ZONE",
			Message:    "destination IP address must not contain a network zone identifier",
		}
	}

	unmapped := addr.Unmap()
	if unmapped.Is4() {
		return classifyIPv4(unmapped)
	}
	return classifyIPv6(unmapped)
}

func classifyIPv4(v4 netip.Addr) IPClassification {
	switch {
	case ipv4UnspecifiedPrefix.Contains(v4) || v4.IsUnspecified():
		return IPClassification{Class: IPClassUnspecified, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_RANGE", Message: "destination IPv4 address belongs to an unspecified range"}
	case ipv4LoopbackPrefix.Contains(v4) || v4.IsLoopback():
		return IPClassification{Class: IPClassLoopback, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_RANGE", Message: "destination IPv4 address belongs to a loopback range"}
	case ipv4LinkLocalPrefix.Contains(v4) || v4.IsLinkLocalUnicast():
		return IPClassification{Class: IPClassLinkLocal, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_RANGE", Message: "destination IPv4 address belongs to a link-local or metadata range"}
	case ipv4MulticastPrefix.Contains(v4) || v4.IsMulticast() || v4.IsLinkLocalMulticast():
		return IPClassification{Class: IPClassMulticast, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_RANGE", Message: "destination IPv4 address belongs to a multicast range"}
	case containsAnyPrefix(ipv4PrivatePrefixes, v4) || v4.IsPrivate():
		return IPClassification{Class: IPClassPrivate, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_RANGE", Message: "destination IPv4 address belongs to a private or CGNAT range"}
	case containsAnyPrefix(ipv4SpecialReservedPrefixes, v4):
		return IPClassification{Class: IPClassSpecialReserved, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_RANGE", Message: "destination IPv4 address belongs to a reserved or documentation range"}
	case !v4.IsGlobalUnicast():
		return IPClassification{Class: IPClassSpecialReserved, Normalized: v4, ReasonCode: "FORBIDDEN_IPV4_CLASS", Message: "destination IPv4 address is not publicly routable"}
	default:
		return IPClassification{Class: IPClassPublicUnicast, Normalized: v4}
	}
}

func classifyIPv6(v6 netip.Addr) IPClassification {
	// RFC 6052 Well-Known NAT64 prefix (64:ff9b::/96): extract the embedded IPv4 address
	// in the low 32 bits and validate it strictly under IPv4 public routing rules.
	if ipv6NAT64WellKnownPrefix.Contains(v6) {
		raw := v6.As16()
		embedded := netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]})
		embClass := classifyIPv4(embedded)
		if embClass.Class != IPClassPublicUnicast {
			return IPClassification{
				Class:        embClass.Class,
				Normalized:   v6,
				IsIPv6:       true,
				IsNAT64:      true,
				EmbeddedIPv4: embedded,
				ReasonCode:   "FORBIDDEN_IPV6_NAT64_TARGET",
				Message:      "destination NAT64 IPv6 address encapsulates a prohibited IPv4 address",
			}
		}
		return IPClassification{
			Class:        IPClassPublicUnicast,
			Normalized:   v6,
			IsIPv6:       true,
			IsNAT64:      true,
			EmbeddedIPv4: embedded,
		}
	}

	switch {
	case ipv6UnspecifiedPrefix.Contains(v6) || v6.IsUnspecified():
		return IPClassification{Class: IPClassUnspecified, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_RANGE", Message: "destination IPv6 address is unspecified"}
	case ipv6LoopbackPrefix.Contains(v6) || v6.IsLoopback():
		return IPClassification{Class: IPClassLoopback, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_RANGE", Message: "destination IPv6 address belongs to a blocked loopback range"}
	case ipv6LinkLocalPrefix.Contains(v6) || v6.IsLinkLocalUnicast():
		return IPClassification{Class: IPClassLinkLocal, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_RANGE", Message: "destination IPv6 address belongs to a blocked link-local range"}
	case ipv6MulticastPrefix.Contains(v6) || v6.IsMulticast() || v6.IsLinkLocalMulticast():
		return IPClassification{Class: IPClassMulticast, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_RANGE", Message: "destination IPv6 address belongs to a blocked multicast range"}
	case ipv6UniqueLocalPrefix.Contains(v6) || v6.IsPrivate():
		return IPClassification{Class: IPClassPrivate, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_RANGE", Message: "destination IPv6 address belongs to a blocked unique-local range"}
	case containsAnyPrefix(ipv6SpecialReservedPrefixes, v6):
		return IPClassification{Class: IPClassSpecialReserved, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_RANGE", Message: "destination IPv6 address belongs to a blocked special-purpose, documentation, or tunnel range"}
	case !ipv6GlobalUnicastPrefix.Contains(v6) || !v6.IsGlobalUnicast():
		return IPClassification{Class: IPClassSpecialReserved, Normalized: v6, IsIPv6: true, ReasonCode: "FORBIDDEN_IPV6_CLASS", Message: "destination IPv6 address is not publicly routable"}
	default:
		return IPClassification{Class: IPClassPublicUnicast, Normalized: v6, IsIPv6: true}
	}
}

// IsAWSMetadataIPv6 reports whether addr is the AWS EC2 IPv6 IMDS address (fd00:ec2::254).
func IsAWSMetadataIPv6(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && ipv6AWSMetadataPrefix.Contains(addr.Unmap())
}

func containsAnyPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// NewIPPolicy constructs a validated IPPolicy from configured lab and worker-internal CIDRs.
func NewIPPolicy(labCIDR, workerInternalCIDR string) (IPPolicy, error) {
	if strings.TrimSpace(labCIDR) == "" {
		labCIDR = DefaultLabSubnetCIDR
	}
	if strings.TrimSpace(workerInternalCIDR) == "" {
		workerInternalCIDR = DefaultWorkerInternalSubnetCIDR
	}

	labPrefix, err := netip.ParsePrefix(strings.TrimSpace(labCIDR))
	if err != nil || !labPrefix.Addr().Is4() {
		return IPPolicy{}, NewPolicyError(KindPrivateLabPolicy, "INVALID_LAB_CIDR", "lab subnet must be a valid IPv4 CIDR", ErrPrivateLabPolicy)
	}
	workerPrefix, err := netip.ParsePrefix(strings.TrimSpace(workerInternalCIDR))
	if err != nil || !workerPrefix.Addr().Is4() {
		return IPPolicy{}, NewPolicyError(KindPrivateLabPolicy, "INVALID_WORKER_CIDR", "worker internal subnet must be a valid IPv4 CIDR", ErrPrivateLabPolicy)
	}

	labPrefix = labPrefix.Masked()
	workerPrefix = workerPrefix.Masked()
	if labPrefix.Overlaps(workerPrefix) {
		return IPPolicy{}, NewPolicyError(KindPrivateLabPolicy, "LAB_WORKER_CIDR_OVERLAP", "lab subnet must not overlap worker internal subnet", ErrPrivateLabPolicy)
	}

	egressPrefix := netip.MustParsePrefix(DefaultEgressExternalSubnetCIDR)
	return IPPolicy{
		LabSubnet:            labPrefix,
		WorkerInternalSubnet: workerPrefix,
		EgressExternalSubnet: egressPrefix,
		ForbiddenPorts:       append([]uint16(nil), DefaultForbiddenPorts...),
	}, nil
}

// ValidatePort checks that port is within 1..65535 and not in ForbiddenPorts.
func (p IPPolicy) ValidatePort(port uint16) error {
	if port == 0 {
		return NewPolicyError(KindForbiddenPort, "PORT_ZERO", "port must be between 1 and 65535", ErrForbiddenPort)
	}
	ports := p.ForbiddenPorts
	if len(ports) == 0 {
		ports = DefaultForbiddenPorts
	}
	if slices.Contains(ports, port) {
		return NewPolicyError(KindForbiddenPort, "FORBIDDEN_INTERNAL_PORT", fmt.Sprintf("port %d is reserved or blocked by SENTRIQ security policy", port), ErrForbiddenPort)
	}
	return nil
}

// ValidatePublicIP checks that addr (after Unmap for IPv4-mapped IPv6) is a valid,
// globally routable unicast address not present in any deny CIDR or internal subnet.
func (p IPPolicy) ValidatePublicIP(addr netip.Addr) error {
	cls := ClassifyIP(addr)
	if cls.Class != IPClassPublicUnicast {
		return NewStagePolicyError(StageIPClassification, KindForbiddenIP, cls.ReasonCode, cls.Message, ErrForbiddenIP)
	}

	if cls.Normalized.Is4() {
		return p.validatePublicIPv4Subnets(cls.Normalized)
	}
	if cls.IsNAT64 && cls.EmbeddedIPv4.IsValid() {
		return p.validatePublicIPv4Subnets(cls.EmbeddedIPv4)
	}
	return nil
}

func (p IPPolicy) validatePublicIPv4Subnets(v4 netip.Addr) error {
	if p.WorkerInternalSubnet.IsValid() && p.WorkerInternalSubnet.Contains(v4) {
		return NewStagePolicyError(StageIPClassification, KindForbiddenIP, "FORBIDDEN_WORKER_SUBNET", "destination IPv4 address belongs to internal worker network", ErrForbiddenIP)
	}
	if p.EgressExternalSubnet.IsValid() && p.EgressExternalSubnet.Contains(v4) {
		return NewStagePolicyError(StageIPClassification, KindForbiddenIP, "FORBIDDEN_EGRESS_SUBNET", "destination IPv4 address belongs to internal egress bridge network", ErrForbiddenIP)
	}
	if p.LabSubnet.IsValid() && p.LabSubnet.Contains(v4) {
		return NewStagePolicyError(StageIPClassification, KindForbiddenIP, "FORBIDDEN_LAB_SUBNET_NON_OPTIN", "destination IPv4 belongs to private lab subnet without is_private_lab opt-in", ErrForbiddenIP)
	}
	return nil
}

// ValidatePrivateLabEndpoints validates the explicit registration list for an
// Authorized Lab Target (`is_private_lab = true`). Returns normalized endpoints.
func (p IPPolicy) ValidatePrivateLabEndpoints(endpoints []LabEndpoint) ([]LabEndpoint, error) {
	if len(endpoints) == 0 {
		return nil, NewPolicyError(KindPrivateLabPolicy, "LAB_ENDPOINTS_REQUIRED", "is_private_lab=true requires at least one explicit private_lab_endpoints entry", ErrPrivateLabPolicy)
	}
	if !p.LabSubnet.IsValid() || !p.LabSubnet.Addr().Is4() {
		return nil, NewPolicyError(KindPrivateLabPolicy, "INVALID_LAB_CIDR", "lab subnet is not configured as a valid IPv4 CIDR", ErrPrivateLabPolicy)
	}

	out := make([]LabEndpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		normHost, err := ValidateAndNormalizeHostname(ep.Host, true)
		if err != nil {
			return nil, NewPolicyError(KindPrivateLabPolicy, "INVALID_LAB_HOST", "private lab endpoint host is invalid", ErrPrivateLabPolicy)
		}
		parsedIP, err := netip.ParseAddr(strings.TrimSpace(ep.IP))
		if err != nil || parsedIP.Is6() || parsedIP.Is4In6() {
			return nil, NewPolicyError(KindPrivateLabPolicy, "LAB_REQUIRES_IPV4", "private lab endpoint IP must be a plain IPv4 address", ErrPrivateLabPolicy)
		}
		if err := p.ValidatePrivateLabIP(parsedIP); err != nil {
			return nil, err
		}
		if err := p.ValidatePort(ep.Port); err != nil {
			return nil, err
		}
		out = append(out, LabEndpoint{
			Host: normHost,
			IP:   parsedIP.String(),
			Port: ep.Port,
		})
	}
	return out, nil
}

// ValidatePrivateLabIP verifies that addr is a valid IPv4 address strictly inside
// LabSubnet, not inside WorkerInternalSubnet or EgressExternalSubnet, and not network/gateway/broadcast.
func (p IPPolicy) ValidatePrivateLabIP(addr netip.Addr) error {
	if !addr.IsValid() || addr.Is6() || addr.Is4In6() {
		return NewPolicyError(KindPrivateLabPolicy, "LAB_REQUIRES_IPV4", "private lab IP must be an unmapped IPv4 address", ErrPrivateLabPolicy)
	}
	if p.WorkerInternalSubnet.IsValid() && p.WorkerInternalSubnet.Contains(addr) {
		return NewPolicyError(KindPrivateLabPolicy, "LAB_FORBIDDEN_WORKER_SUBNET", "private lab target cannot reside inside internal worker subnet", ErrPrivateLabPolicy)
	}
	if p.EgressExternalSubnet.IsValid() && p.EgressExternalSubnet.Contains(addr) {
		return NewPolicyError(KindPrivateLabPolicy, "LAB_FORBIDDEN_EGRESS_SUBNET", "private lab target cannot reside inside egress bridge subnet", ErrPrivateLabPolicy)
	}
	if !p.LabSubnet.IsValid() || !p.LabSubnet.Contains(addr) {
		return NewPolicyError(KindPrivateLabPolicy, "LAB_OUTSIDE_CIDR", "private lab IP falls outside configured sentriq-lab-targets CIDR", ErrPrivateLabPolicy)
	}

	// Reject network address (.0), gateway address (.1 for /24 or prefix.Next()), and broadcast address.
	networkAddr := p.LabSubnet.Masked().Addr()
	gatewayAddr := networkAddr.Next()
	broadcastAddr := ipv4Broadcast(p.LabSubnet)
	if addr == networkAddr || addr == gatewayAddr || addr == broadcastAddr {
		return NewPolicyError(KindPrivateLabPolicy, "LAB_GATEWAY_OR_BROADCAST", "private lab IP cannot target network, gateway, or broadcast address", ErrPrivateLabPolicy)
	}

	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return NewPolicyError(KindForbiddenIP, "FORBIDDEN_LAB_SPECIAL_IP", "private lab IP cannot be loopback, link-local, multicast, or unspecified", ErrForbiddenIP)
	}
	return nil
}

// ValidateExactLabEndpoint enforces strict (host, ip, port) tuple matching against registered
// Authorized Lab Endpoints, plus ValidatePrivateLabIP and ValidatePort.
func (p IPPolicy) ValidateExactLabEndpoint(host string, addr netip.Addr, port uint16, endpoints []LabEndpoint) error {
	if err := p.ValidatePort(port); err != nil {
		return err
	}
	unmapped := addr.Unmap()
	if addr.Is4In6() || unmapped.Is6() {
		return NewPolicyError(KindPrivateLabPolicy, "LAB_REQUIRES_IPV4", "private lab IP must be unmapped IPv4", ErrPrivateLabPolicy)
	}
	if err := p.ValidatePrivateLabIP(unmapped); err != nil {
		return err
	}
	normHost := strings.ToLower(strings.TrimSpace(host))
	if normHost == "" {
		return NewPolicyError(KindPrivateLabPolicy, "INVALID_LAB_HOST", "private lab target host is required", ErrPrivateLabPolicy)
	}
	for _, ep := range endpoints {
		if strings.EqualFold(strings.TrimSpace(ep.Host), normHost) &&
			strings.TrimSpace(ep.IP) == unmapped.String() &&
			ep.Port == port {
			return nil
		}
	}
	return NewPolicyError(KindPrivateLabPolicy, "LAB_EXACT_TUPLE_UNREGISTERED", "destination (host, ip, port) does not match any approved private_lab_endpoints entry", ErrPrivateLabPolicy)
}

func ipv4Broadcast(prefix netip.Prefix) netip.Addr {
	b := prefix.Masked().Addr().As4()
	hostBits := 32 - prefix.Bits()
	var mask uint32
	if hostBits >= 32 {
		mask = 0xFFFFFFFF
	} else {
		mask = (uint32(1) << hostBits) - 1
	}
	val := binary.BigEndian.Uint32(b[:]) | mask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	return netip.AddrFrom4(out)
}

// MustParsePrefixes parses static CIDR lists and panics only on programmer typos.
func MustParsePrefixes(cidrs ...string) []netip.Prefix {
	return mustParsePrefixes(cidrs...)
}

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}
