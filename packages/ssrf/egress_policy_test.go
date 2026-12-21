package ssrf

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestCentralizedIPv4AndIPv6ClassificationBoundaries(t *testing.T) {
	t.Parallel()
	pol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	allowed := []struct {
		name string
		ip   string
		nat  bool
	}{
		{"public_ipv4_example", "93.184.216.34", false},
		{"public_ipv4_nvidia_a1", "75.2.113.119", false},
		{"public_ipv4_nvidia_a2", "99.83.136.103", false},
		{"public_ipv4_before_cgnat", "100.63.255.255", false},
		{"public_ipv4_after_cgnat", "100.128.0.0", false},
		{"public_ipv4_before_172_16", "172.15.255.255", false},
		{"public_ipv4_after_172_31", "172.32.0.0", false},
		{"public_ipv4_mapped_ipv6", "::ffff:93.184.216.34", false},
		{"public_ipv6_google_gemini", "2001:4860:4840:400::", false},
		{"public_ipv6_openai_cf1", "2606:4700:7::f3", false},
		{"public_ipv6_openai_cf2", "2a06:98c1:58::f3", false},
		{"public_ipv6_anthropic", "2607:6bc0::10", false},
		{"public_ipv6_openrouter", "2606:4700::6812:273", false},
		{"public_ipv6_apnic_2001_200", "2001:200::1", false},
		{"public_ipv6_before_doc_db8", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"public_ipv6_after_doc_db8", "2001:db9::1", false},
		{"public_ipv6_2000_lower_bound", "2000::1", false},
		{"public_ipv6_3fff_outside_doc", "3fff:1000::1", false},
		{"nat64_well_known_nvidia_1", "64:ff9b::4b02:7177", true},
		{"nat64_well_known_nvidia_2", "64:ff9b::6353:8867", true},
		{"nat64_well_known_expanded", "0064:ff9b:0000:0000:0000:0000:5db8:d822", true},
	}

	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			t.Parallel()
			addr := netip.MustParseAddr(tc.ip)
			cls := ClassifyIP(addr)
			if cls.Class != IPClassPublicUnicast || cls.IsNAT64 != tc.nat {
				t.Fatalf("ClassifyIP(%s) = %+v, want Class=public_unicast IsNAT64=%v", tc.ip, cls, tc.nat)
			}
			if err := pol.ValidatePublicIP(addr); err != nil {
				t.Fatalf("ValidatePublicIP(%s) unexpected error: %v", tc.ip, err)
			}
		})
	}

	blocked := []struct {
		name      string
		ip        string
		wantClass IPClass
	}{
		// Unspecified
		{"ipv4_unspecified_zero", "0.0.0.0", IPClassUnspecified},
		{"ipv4_unspecified_top", "0.255.255.255", IPClassUnspecified},
		{"ipv6_unspecified", "::", IPClassUnspecified},
		{"ipv6_unspecified_expanded", "0000:0000:0000:0000:0000:0000:0000:0000", IPClassUnspecified},
		// Loopback
		{"ipv4_loopback", "127.0.0.1", IPClassLoopback},
		{"ipv4_loopback_top", "127.255.255.254", IPClassLoopback},
		{"ipv6_loopback", "::1", IPClassLoopback},
		{"ipv6_loopback_expanded", "0000:0000:0000:0000:0000:0000:0000:0001", IPClassLoopback},
		// Link-local & Metadata
		{"ipv4_link_local_imds", "169.254.169.254", IPClassLinkLocal},
		{"ipv6_link_local", "fe80::1", IPClassLinkLocal},
		{"ipv6_link_local_upper_bound", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", IPClassLinkLocal},
		// Private & Unique-Local
		{"ipv4_rfc1918_10", "10.0.0.1", IPClassPrivate},
		{"ipv4_rfc1918_172_16", "172.16.0.1", IPClassPrivate},
		{"ipv4_rfc1918_192_168", "192.168.1.1", IPClassPrivate},
		{"ipv4_cgnat", "100.64.0.1", IPClassPrivate},
		{"ipv6_ula_fc00", "fc00::1", IPClassPrivate},
		{"ipv6_ula_aws_imds", "fd00:ec2::254", IPClassPrivate},
		{"ipv6_ula_upper_bound", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", IPClassPrivate},
		// Multicast
		{"ipv4_multicast", "224.0.0.1", IPClassMulticast},
		{"ipv6_multicast", "ff02::1", IPClassMulticast},
		// IPv4-mapped IPv6
		{"ipv4_mapped_loopback", "::ffff:127.0.0.1", IPClassLoopback},
		{"ipv4_mapped_hex_loopback", "0:0:0:0:0:ffff:7f00:1", IPClassLoopback},
		{"ipv4_mapped_imds", "::ffff:169.254.169.254", IPClassLinkLocal},
		{"ipv4_mapped_rfc1918", "::ffff:10.20.30.40", IPClassPrivate},
		{"ipv4_mapped_testnet1", "::ffff:192.0.2.1", IPClassSpecialReserved},
		// NAT64 wrapping prohibited IPv4
		{"nat64_loopback", "64:ff9b::127.0.0.1", IPClassLoopback},
		{"nat64_loopback_hex", "0064:ff9b::7f00:0001", IPClassLoopback},
		{"nat64_imds", "64:ff9b::169.254.169.254", IPClassLinkLocal},
		{"nat64_rfc1918_10", "64:ff9b::10.0.0.1", IPClassPrivate},
		{"nat64_cgnat", "64:ff9b::100.64.0.1", IPClassPrivate},
		{"nat64_unspecified", "64:ff9b::0.0.0.0", IPClassUnspecified},
		{"nat64_multicast", "64:ff9b::224.0.0.1", IPClassMulticast},
		{"nat64_doc_testnet", "64:ff9b::192.0.2.10", IPClassSpecialReserved},
		// IANA special-purpose IPv4 & IPv6 ranges & boundaries
		{"ipv4_ietf_protocol", "192.0.0.1", IPClassSpecialReserved},
		{"ipv4_testnet_1", "192.0.2.1", IPClassSpecialReserved},
		{"ipv4_6to4_relay", "192.88.99.1", IPClassSpecialReserved},
		{"ipv4_benchmark", "198.18.0.1", IPClassSpecialReserved},
		{"ipv4_testnet_2", "198.51.100.1", IPClassSpecialReserved},
		{"ipv4_testnet_3", "203.0.113.1", IPClassSpecialReserved},
		{"ipv4_reserved_240", "240.0.0.1", IPClassSpecialReserved},
		{"ipv4_broadcast", "255.255.255.255", IPClassSpecialReserved},
		{"ipv6_deprecated_compat", "::127.0.0.1", IPClassSpecialReserved},
		{"ipv6_siit_translated", "::ffff:0:127.0.0.1", IPClassSpecialReserved},
		{"ipv6_nat64_local_use", "64:ff9b:1::1", IPClassSpecialReserved},
		{"ipv6_discard_only", "100::1", IPClassSpecialReserved},
		{"ipv6_dummy_prefix", "100:0:0:1::1", IPClassSpecialReserved},
		{"ipv6_srv6_sid", "5f00::1", IPClassSpecialReserved},
		{"ipv6_teredo", "2001::1", IPClassSpecialReserved},
		{"ipv6_benchmark", "2001:2::1", IPClassSpecialReserved},
		{"ipv6_orchid_v1", "2001:10::1", IPClassSpecialReserved},
		{"ipv6_orchid_v2", "2001:20::1", IPClassSpecialReserved},
		{"ipv6_doc_db8", "2001:db8::1", IPClassSpecialReserved},
		{"ipv6_6to4", "2002:7f00:0001::1", IPClassSpecialReserved},
		{"ipv6_doc_3fff", "3fff::1", IPClassSpecialReserved},
		{"ipv6_deprecated_sitelocal", "fec0::1", IPClassSpecialReserved},
		{"ipv6_below_2000_3", "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", IPClassSpecialReserved},
		{"ipv6_above_2000_3", "4000::1", IPClassSpecialReserved},
		// Zone IDs must never bypass prefix checks
		{"ipv6_zone_link_local", "fe80::1%eth0", IPClassInvalid},
		{"ipv6_zone_ula", "fc00::1%eth0", IPClassInvalid},
		{"ipv6_zone_doc", "2001:db8::1%eth0", IPClassInvalid},
		{"ipv6_zone_public", "2606:4700::1%eth0", IPClassInvalid},
	}

	for _, tc := range blocked {
		t.Run("block_"+tc.name, func(t *testing.T) {
			t.Parallel()
			addr := netip.MustParseAddr(tc.ip)
			cls := ClassifyIP(addr)
			if cls.Class != tc.wantClass {
				t.Fatalf("ClassifyIP(%s) class = %s, want %s (%+v)", tc.ip, cls.Class, tc.wantClass, cls)
			}
			err := pol.ValidatePublicIP(addr)
			if !errors.Is(err, ErrForbiddenIP) {
				t.Fatalf("ValidatePublicIP(%s) = %v, want ErrForbiddenIP", tc.ip, err)
			}
			var polErr *PolicyError
			if !errors.As(err, &polErr) || polErr.Stage != StageIPClassification || polErr.ReasonCode == "" {
				t.Fatalf("expected PolicyError with StageIPClassification and ReasonCode, got %+v", err)
			}
		})
	}

	// Internal SENTRIQ subnets encapsulated inside NAT64 must also be rejected.
	for _, nat64Internal := range []string{
		"64:ff9b::172.28.0.2",
		"64:ff9b::172.29.0.10",
		"64:ff9b::172.30.0.10",
	} {
		if err := pol.ValidatePublicIP(netip.MustParseAddr(nat64Internal)); !errors.Is(err, ErrForbiddenIP) {
			t.Fatalf("expected NAT64 internal subnet %s rejected, got %v", nat64Internal, err)
		}
	}
}

func TestMixedDNSResponsesFailClosedWithActionableStageError(t *testing.T) {
	t.Parallel()
	pol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	cases := []struct {
		name  string
		addrs []netip.Addr
	}{
		{
			name: "public_v4_and_nat64_loopback",
			addrs: []netip.Addr{
				netip.MustParseAddr("75.2.113.119"),
				netip.MustParseAddr("64:ff9b::127.0.0.1"),
			},
		},
		{
			name: "public_v6_and_ula",
			addrs: []netip.Addr{
				netip.MustParseAddr("2606:4700:7::f3"),
				netip.MustParseAddr("fd00:ec2::254"),
			},
		},
		{
			name: "public_v6_and_doc_2001_db8",
			addrs: []netip.Addr{
				netip.MustParseAddr("2001:4860:4840:400::"),
				netip.MustParseAddr("2001:db8::1"),
			},
		},
		{
			name: "nat64_public_and_link_local_zone",
			addrs: []netip.Addr{
				netip.MustParseAddr("64:ff9b::4b02:7177"),
				netip.MustParseAddr("fe80::1%eth0"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ResolveAndValidateHost(context.Background(), staticResolver{"mixed.example.com": tc.addrs}, pol, "mixed.example.com", 443, false, nil)
			if !errors.Is(err, ErrForbiddenIP) {
				t.Fatalf("expected ErrForbiddenIP, got %v", err)
			}
			var polErr *PolicyError
			if !errors.As(err, &polErr) {
				t.Fatalf("expected *PolicyError, got %T", err)
			}
			if polErr.Stage != StageDNSResolution || polErr.ReasonCode != "DNS_MIXED_FORBIDDEN_IP" {
				t.Fatalf("unexpected stage/reason: stage=%s reason=%s", polErr.Stage, polErr.ReasonCode)
			}
			// Ensure no raw IP address is leaked in user-facing error message.
			if strings.Contains(polErr.Error(), "127.0.0.1") || strings.Contains(polErr.Error(), "fd00:") || strings.Contains(polErr.Error(), "fe80:") {
				t.Fatalf("error message leaked sensitive IP: %q", polErr.Error())
			}
		})
	}
}

func TestProviderRegistryAndProxyOnlyEgressPolicy(t *testing.T) {
	t.Parallel()
	ipPol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	basePolicy, err := NewEgressPolicy(EgressPolicyConfig{
		Mode:     EgressModePublicHTTPS,
		IPPolicy: ipPol,
	})
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}

	reg, err := NewProviderRegistry(basePolicy,
		ProviderEndpointSpec{ID: "nvidia", BaseURL: "https://integrate.api.nvidia.com/v1"},
		ProviderEndpointSpec{ID: "openai", BaseURL: "https://api.openai.com/v1"},
		ProviderEndpointSpec{ID: "anthropic", BaseURL: "https://api.anthropic.com/v1"},
		ProviderEndpointSpec{ID: "gemini", BaseURL: "https://generativelanguage.googleapis.com/v1beta"},
		ProviderEndpointSpec{ID: "openrouter", BaseURL: "https://openrouter.ai/api/v1"},
	)
	if err != nil {
		t.Fatalf("NewProviderRegistry: %v", err)
	}

	// Register a future custom provider via configuration without modifying EgressPolicy.
	if err := reg.Register(ProviderEndpointSpec{
		ID:           "custom_future_llm",
		BaseURL:      "https://llm.custom-provider.example/v2",
		AllowedHosts: []string{"llm.custom-provider.example", "cdn.custom-provider.example"},
	}); err != nil {
		t.Fatalf("register custom provider: %v", err)
	}

	provPol, ok, err := reg.PolicyForProvider("custom_future_llm")
	if err != nil || !ok {
		t.Fatalf("PolicyForProvider: ok=%v err=%v", ok, err)
	}
	if _, err := provPol.ValidateURL("https://llm.custom-provider.example/v2/chat"); err != nil {
		t.Fatalf("expected allowlisted provider URL valid, got %v", err)
	}
	if _, err := provPol.ValidateURL("https://evil.example.com/v2/chat"); !errors.Is(err, ErrInvalidHostname) {
		t.Fatalf("expected non-allowlisted host rejected, got %v", err)
	}
	if _, err := provPol.ValidateURL("http://llm.custom-provider.example/v2/chat"); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("expected non-HTTPS rejected, got %v", err)
	}

	// Proxy-only enforcement must fail closed when ProxyURL is missing.
	if _, err := NewEgressPolicy(EgressPolicyConfig{
		Mode:         EgressModePublicHTTPS,
		IPPolicy:     ipPol,
		RequireProxy: true,
	}); err == nil {
		t.Fatal("expected RequireProxy=true without ProxyURL to fail closed")
	}

	proxyPol, err := NewEgressPolicy(EgressPolicyConfig{
		Mode:         EgressModePublicHTTPS,
		IPPolicy:     ipPol,
		ProxyURL:     "http://172.28.0.2:3128",
		RequireProxy: true,
	})
	if err != nil {
		t.Fatalf("NewEgressPolicy(proxy): %v", err)
	}
	if _, _, _, err := proxyPol.DialPinned(context.Background(), nil, "tcp", "api.openai.com:443"); err == nil {
		t.Fatal("expected DialPinned blocked when RequireProxy=true")
	}
}
