package ssrf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func mustDefaultPolicy(t *testing.T) IPPolicy {
	t.Helper()
	pol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	return pol
}

func TestPositiveURLAndIPCases(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	// 1. HTTP public URL & IPv4 public.
	c1, err := ValidateWebsiteURL("HTTP://Example.COM:8080/login?next=/home", pol, false, nil)
	if err != nil {
		t.Fatalf("expected valid public HTTP URL, got: %v", err)
	}
	if c1.CanonicalURL != "http://example.com:8080/login?next=/home" || c1.Port != 8080 {
		t.Fatalf("unexpected canonical HTTP URL: %+v", c1)
	}

	// 2. HTTPS public URL.
	c2, err := ValidateWebsiteURL("https://staging.example.test/api/v1/health", pol, false, nil)
	if err != nil {
		t.Fatalf("expected valid public HTTPS URL, got: %v", err)
	}
	if c2.CanonicalURL != "https://staging.example.test/api/v1/health" || c2.Port != 443 {
		t.Fatalf("unexpected canonical HTTPS URL: %+v", c2)
	}

	// 3. Public IPv4 literal.
	c3, err := ValidateWebsiteURL("https://93.184.216.34/app", pol, false, nil)
	if err != nil || !c3.IsIPLiteral || c3.LiteralIP != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("expected valid public IPv4 URL, got %+v err=%v", c3, err)
	}

	// 4. Public IPv6 literal.
	c4, err := ValidateWebsiteURL("https://[2606:4700:4700::1111]:8443/v1", pol, false, nil)
	if err != nil || c4.CanonicalURL != "https://[2606:4700:4700::1111]:8443/v1" {
		t.Fatalf("expected valid public IPv6 URL, got %+v err=%v", c4, err)
	}

	// 5. GitHub repository valid.
	gh, err := ValidateGitHubRepoURL("https://github.com/sentriq-org/demo_repo.v1")
	if err != nil || gh.CanonicalURL != "https://github.com/sentriq-org/demo_repo.v1" {
		t.Fatalf("expected valid GitHub repo URL, got %+v err=%v", gh, err)
	}

	// 6. IDNA Punycode normalization.
	idn, err := ValidateWebsiteURL("https://münchen.example.com/shop", pol, false, nil)
	if err != nil || !strings.HasPrefix(idn.Host, "xn--") {
		t.Fatalf("expected Punycode normalized IDN host, got %+v err=%v", idn, err)
	}

	// 7. Valid Private Lab endpoint (172.29.0.10:3000 inside sentriq-lab-targets).
	labEps, err := pol.ValidatePrivateLabEndpoints([]LabEndpoint{
		{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3000},
	})
	if err != nil {
		t.Fatalf("expected valid private lab endpoint, got: %v", err)
	}
	labTarget, err := ValidateWebsiteURL("http://dummy-shop.lab:3000/login", pol, true, labEps)
	if err != nil || labTarget.CanonicalURL != "http://dummy-shop.lab:3000/login" {
		t.Fatalf("expected valid private lab URL, got %+v err=%v", labTarget, err)
	}
}

func TestNegativeSSRFObfuscationAndValidationCases(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	cases := []struct {
		name    string
		url     string
		wantErr error
	}{
		{"localhost", "http://localhost/admin", ErrInvalidHostname},
		{"localhost_subdomain", "http://api.localhost/admin", ErrInvalidHostname},
		{"localhost_trailing_dot", "http://localhost./admin", ErrInvalidHostname},
		{"ipv4_loopback_127", "http://127.0.0.1/metrics", ErrForbiddenIP},
		{"ipv4_loopback_127_other", "http://127.0.1.1:8080/", ErrForbiddenIP},
		{"cloud_metadata_169_254", "http://169.254.169.254/latest/meta-data/", ErrForbiddenIP},
		{"private_10_0_0_1", "http://10.0.0.1/internal", ErrForbiddenIP},
		{"private_172_16_0_1", "http://172.16.0.1/internal", ErrForbiddenIP},
		{"private_192_168_1_1", "http://192.168.1.1/router", ErrForbiddenIP},
		{"cgnat_100_64", "http://100.64.0.1/", ErrForbiddenIP},
		{"unspecified_0_0_0_0", "http://0.0.0.0:8080/", ErrForbiddenIP},
		{"ipv6_loopback", "http://[::1]:8080/", ErrForbiddenIP},
		{"ipv6_unique_local_metadata", "http://[fd00:ec2::254]/latest/meta-data/", ErrForbiddenIP},
		{"ipv6_link_local", "http://[fe80::1]/", ErrForbiddenIP},
		{"ipv4_mapped_ipv6_loopback", "http://[::ffff:127.0.0.1]/", ErrForbiddenIP},
		{"ipv4_mapped_ipv6_hex_loopback", "http://[0:0:0:0:0:ffff:7f00:1]/", ErrForbiddenIP},
		{"ipv4_mapped_ipv6_metadata", "http://[::ffff:169.254.169.254]/", ErrForbiddenIP},
		{"integer_ipv4_2130706433", "http://2130706433/", ErrInvalidHostname},
		{"octal_ipv4_0177", "http://0177.0.0.1/", ErrInvalidHostname},
		{"hex_ipv4_0x7f", "http://0x7f.0.0.1/", ErrInvalidHostname},
		{"hex_integer_ipv4", "http://0x7f000001/", ErrInvalidHostname},
		{"shorthand_ipv4_127_1", "http://127.1/", ErrInvalidHostname},
		{"userinfo_at_host", "https://user:pass@example.com/", ErrInvalidURL},
		{"fragment_in_url", "https://example.com/page#section", ErrInvalidURL},
		{"path_traversal", "https://example.com/api/../admin", ErrInvalidURL},
		{"encoded_path_traversal", "https://example.com/api/%2e%2e/admin", ErrInvalidURL},
		{"control_char_newline", "https://example.com/\nHost:evil", ErrInvalidURL},
		{"file_scheme", "file:///etc/passwd", ErrUnsupportedScheme},
		{"gopher_scheme", "gopher://127.0.0.1:5432/_INFO", ErrUnsupportedScheme},
		{"javascript_scheme", "javascript:alert(1)", ErrUnsupportedScheme},
		{"forbidden_port_postgres", "https://example.com:5432/", ErrForbiddenPort},
		{"forbidden_port_control_plane", "https://example.com:8090/", ErrForbiddenPort},
		{"forbidden_port_ollama", "https://example.com:11434/", ErrForbiddenPort},
		{"forbidden_port_docker", "https://example.com:2375/", ErrForbiddenPort},
		{"invalid_port_zero", "https://example.com:0/", ErrForbiddenPort},
		{"invalid_port_overflow", "https://example.com:70000/", ErrForbiddenPort},
		{"malformed_hostname_double_dot", "https://bad..example.com/", ErrInvalidHostname},
		{"malformed_hostname_leading_dash", "https://-bad.example.com/", ErrInvalidHostname},
		{"fullwidth_unicode_dot_spoof", "http://127\uff0e0\uff0e0\uff0e1/", ErrInvalidHostname},
		{"circled_digit_spoof", "http://①②⑦.0.0.1/", ErrInvalidHostname},
		{"worker_internal_subnet_non_lab", "http://172.28.0.10:3000/", ErrForbiddenIP},
		{"lab_subnet_without_opt_in", "http://172.29.0.10:3000/", ErrForbiddenIP},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateWebsiteURL(tc.url, pol, false, nil)
			if err == nil {
				t.Fatalf("expected error %v for %s (%q), got nil", tc.wantErr, tc.name, tc.url)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v for %s (%q), got %v", tc.wantErr, tc.name, tc.url, err)
			}
		})
	}
}

func TestNegativeGitHubRepoValidationCases(t *testing.T) {
	t.Parallel()

	badRepos := []struct {
		name    string
		url     string
		wantErr error
	}{
		{"http_not_https", "http://github.com/org/repo", ErrUnsupportedScheme},
		{"ssh_scheme", "ssh://git@github.com/org/repo", ErrInvalidURL},
		{"wrong_host_gitlab", "https://gitlab.com/org/repo", ErrInvalidHostname},
		{"subpath_too_deep", "https://github.com/org/repo/tree/main", ErrInvalidURL},
		{"only_owner", "https://github.com/org", ErrInvalidURL},
		{"with_query", "https://github.com/org/repo?tab=readme", ErrInvalidURL},
		{"with_fragment", "https://github.com/org/repo#L10", ErrInvalidURL},
		{"with_port", "https://github.com:443/org/repo", ErrForbiddenPort},
		{"with_userinfo", "https://token@github.com/org/repo", ErrInvalidURL},
		{"traversal_repo", "https://github.com/org/..", ErrInvalidURL},
	}

	for _, tc := range badRepos {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateGitHubRepoURL(tc.url)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v for %s (%q), got %v", tc.wantErr, tc.name, tc.url, err)
			}
		})
	}
}

func TestPrivateLabPolicyBoundaryCases(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	// Empty endpoints rejected.
	if _, err := pol.ValidatePrivateLabEndpoints(nil); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected ErrPrivateLabPolicy for empty endpoints, got %v", err)
	}

	// Reject gateway (.1), network (.0), broadcast (.255), worker subnet (172.28.0.x),
	// other RFC1918 (192.168.x, 10.x), IPv6, and SENTRIQ internal ports.
	badEndpoints := []struct {
		name string
		ep   LabEndpoint
		want error
	}{
		{"network_addr", LabEndpoint{Host: "dummy.lab", IP: "172.29.0.0", Port: 3000}, ErrPrivateLabPolicy},
		{"gateway_addr", LabEndpoint{Host: "dummy.lab", IP: "172.29.0.1", Port: 3000}, ErrPrivateLabPolicy},
		{"broadcast_addr", LabEndpoint{Host: "dummy.lab", IP: "172.29.0.255", Port: 3000}, ErrPrivateLabPolicy},
		{"worker_internal_subnet", LabEndpoint{Host: "worker.lab", IP: "172.28.0.10", Port: 3000}, ErrPrivateLabPolicy},
		{"other_rfc1918_192", LabEndpoint{Host: "lan.lab", IP: "192.168.1.50", Port: 3000}, ErrPrivateLabPolicy},
		{"other_rfc1918_10", LabEndpoint{Host: "lan.lab", IP: "10.0.0.5", Port: 3000}, ErrPrivateLabPolicy},
		{"loopback_ip", LabEndpoint{Host: "dummy.lab", IP: "127.0.0.1", Port: 3000}, ErrPrivateLabPolicy},
		{"ipv6_not_allowed", LabEndpoint{Host: "dummy.lab", IP: "::1", Port: 3000}, ErrPrivateLabPolicy},
		{"ipv4_mapped_ipv6", LabEndpoint{Host: "dummy.lab", IP: "::ffff:172.29.0.10", Port: 3000}, ErrPrivateLabPolicy},
		{"forbidden_port_postgres", LabEndpoint{Host: "dummy.lab", IP: "172.29.0.10", Port: 5432}, ErrForbiddenPort},
		{"forbidden_port_control_plane", LabEndpoint{Host: "dummy.lab", IP: "172.29.0.10", Port: 8090}, ErrForbiddenPort},
		{"forbidden_port_docker", LabEndpoint{Host: "dummy.lab", IP: "172.29.0.10", Port: 2375}, ErrForbiddenPort},
	}

	for _, tc := range badEndpoints {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := pol.ValidatePrivateLabEndpoints([]LabEndpoint{tc.ep}); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v for %s, got %v", tc.want, tc.name, err)
			}
		})
	}

	// Host/port mismatch between target URL and registered private_lab_endpoints must fail.
	validEps := []LabEndpoint{{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3000}}
	if _, err := ValidateWebsiteURL("http://dummy-shop.lab:3001/", pol, true, validEps); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected port mismatch rejection, got %v", err)
	}
	if _, err := ValidateWebsiteURL("http://other-host.lab:3000/", pol, true, validEps); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected host mismatch rejection, got %v", err)
	}
}
