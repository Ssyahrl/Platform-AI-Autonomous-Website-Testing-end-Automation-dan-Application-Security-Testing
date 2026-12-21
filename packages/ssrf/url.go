package ssrf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// MaxHostnameLen is the RFC 1035 maximum ASCII hostname length.
const MaxHostnameLen = 253

const maxHostnameLen = MaxHostnameLen

// CanonicalTarget holds the validated, canonicalized representation of a website
// or GitHub repository URL without silently mutating destination semantics.
type CanonicalTarget struct {
	RawURL          string
	CanonicalURL    string
	Scheme          string
	Host            string // ASCII / Punycode-normalized lowercase host without port
	Port            uint16 // Resolved TCP port (explicit port or default 80/443)
	HasExplicitPort bool
	IsIPLiteral     bool
	LiteralIP       netip.Addr
}

// ValidateWebsiteURL strictly validates and canonicalizes a web_url target against
// SSRF syntactic policies and private lab rules.
func ValidateWebsiteURL(raw string, policy IPPolicy, isPrivateLab bool, labEndpoints []LabEndpoint) (CanonicalTarget, error) {
	u, err := ParseAndVerifyBasicURL(raw, false)
	if err != nil {
		return CanonicalTarget{}, err
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return CanonicalTarget{}, NewPolicyError(KindUnsupportedScheme, "UNSUPPORTED_SCHEME", "only http and https schemes are permitted for web targets", ErrUnsupportedScheme)
	}
	if u.Host == "" {
		return CanonicalTarget{}, NewPolicyError(KindInvalidURL, "MISSING_HOST", "URL host is required", ErrInvalidURL)
	}

	rawHost := u.Hostname()
	rawPortStr := u.Port()
	hasExplicitPort := rawPortStr != ""

	port, err := ResolveAndCheckPort(scheme, rawPortStr, policy)
	if err != nil {
		return CanonicalTarget{}, err
	}

	normHost, literalIP, isIP, err := validateHostAndLiteral(rawHost, policy, isPrivateLab, labEndpoints, port)
	if err != nil {
		return CanonicalTarget{}, err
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

// ValidateGitHubRepoURL strictly enforces `https://github.com/<owner>/<repo>`
// with zero userinfo, query, fragment, traversal, or non-HTTPS port.
func ValidateGitHubRepoURL(raw string) (CanonicalTarget, error) {
	u, err := ParseAndVerifyBasicURL(raw, true)
	if err != nil {
		return CanonicalTarget{}, err
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		return CanonicalTarget{}, NewPolicyError(KindUnsupportedScheme, "GITHUB_REQUIRES_HTTPS", "GitHub repository URLs must use https", ErrUnsupportedScheme)
	}
	if u.Host == "" {
		return CanonicalTarget{}, NewPolicyError(KindInvalidURL, "MISSING_HOST", "URL host is required", ErrInvalidURL)
	}

	host, err := ValidateAndNormalizeHostname(u.Hostname(), false)
	if err != nil || host != "github.com" {
		return CanonicalTarget{}, NewPolicyError(KindInvalidHostname, "INVALID_GITHUB_HOST", "GitHub repository URL host must be github.com", ErrInvalidHostname)
	}

	if p := u.Port(); p != "" {
		return CanonicalTarget{}, NewPolicyError(KindForbiddenPort, "GITHUB_EXPLICIT_PORT_DISALLOWED", "GitHub repository URL must not specify a custom port", ErrForbiddenPort)
	}
	if u.RawQuery != "" {
		return CanonicalTarget{}, NewPolicyError(KindInvalidURL, "GITHUB_QUERY_DISALLOWED", "GitHub repository URL must not contain query parameters", ErrInvalidURL)
	}

	trimmedPath := strings.TrimPrefix(u.Path, "/")
	trimmedPath = strings.TrimSuffix(trimmedPath, "/")
	parts := strings.Split(trimmedPath, "/")
	if len(parts) != 2 || !isValidGitHubSegment(parts[0]) || !isValidGitHubSegment(parts[1]) {
		return CanonicalTarget{}, NewPolicyError(KindInvalidURL, "INVALID_GITHUB_REPO_PATH", "GitHub repository URL must match https://github.com/<owner>/<repo>", ErrInvalidURL)
	}

	canonical := "https://github.com/" + parts[0] + "/" + parts[1]
	return CanonicalTarget{
		RawURL:       raw,
		CanonicalURL: canonical,
		Scheme:       "https",
		Host:         "github.com",
		Port:         443,
	}, nil
}

// ValidateAndNormalizeHostname validates hostname length, label rules, rejects
// IP obfuscation forms and local names (unless allowed for registered private lab),
// and applies RFC 3492 Punycode normalization for Unicode labels.
func ValidateAndNormalizeHostname(rawHost string, allowPrivateLabNames bool) (string, error) {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return "", NewPolicyError(KindInvalidHostname, "EMPTY_HOSTNAME", "hostname must not be empty", ErrInvalidHostname)
	}
	if strings.ContainsAny(host, " \t\r\n/@\\#?") {
		return "", NewPolicyError(KindInvalidHostname, "ILLEGAL_HOST_CHARS", "hostname contains prohibited characters", ErrInvalidHostname)
	}

	for _, r := range host {
		if r == '\u3002' || r == '\uff0e' || r == '\uff61' || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", NewPolicyError(KindInvalidHostname, "SUSPICIOUS_HOST_UNICODE", "hostname contains prohibited Unicode control or confusable dot characters", ErrInvalidHostname)
		}
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), nil
	}

	if strings.HasSuffix(host, ".") {
		return "", NewPolicyError(KindInvalidHostname, "TRAILING_DOT_HOST", "hostname must not end with a trailing dot", ErrInvalidHostname)
	}

	if LooksLikeObfuscatedIPv4(host) {
		return "", NewPolicyError(KindInvalidHostname, "OBFUSCATED_IP", "obfuscated IPv4 notations (decimal integer, octal, hex, shorthand) are prohibited", ErrInvalidHostname)
	}

	asciiHost, err := normalizeHostIDNA(host)
	if err != nil {
		return "", err
	}
	if len(asciiHost) > maxHostnameLen {
		return "", NewPolicyError(KindInvalidHostname, "HOSTNAME_TOO_LONG", "hostname exceeds 253 characters", ErrInvalidHostname)
	}

	labels := strings.Split(asciiHost, ".")
	for _, lbl := range labels {
		if !isValidDNSLabel(lbl) {
			return "", NewPolicyError(KindInvalidHostname, "INVALID_DNS_LABEL", "hostname contains an invalid DNS label", ErrInvalidHostname)
		}
	}

	if IsReservedLocalHostname(asciiHost, allowPrivateLabNames) {
		return "", NewPolicyError(KindInvalidHostname, "LOCAL_HOSTNAME_BLOCKED", "localhost and internal reserved hostnames are prohibited", ErrInvalidHostname)
	}

	return asciiHost, nil
}

// ParseAndVerifyBasicURL verifies URL syntax and rejects fragments, control chars, backslashes, userinfo, and traversal.
func ParseAndVerifyBasicURL(raw string, rejectTrailingQuery bool) (*url.URL, error) {
	if raw == "" {
		return nil, NewPolicyError(KindInvalidURL, "EMPTY_URL", "URL must not be empty", ErrInvalidURL)
	}
	if strings.Contains(raw, "#") {
		return nil, NewPolicyError(KindInvalidURL, "FRAGMENT_DISALLOWED", "URL fragments (#) are prohibited", ErrInvalidURL)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return nil, NewPolicyError(KindInvalidURL, "CONTROL_OR_WHITESPACE", "URL must not contain control characters or whitespace", ErrInvalidURL)
		}
	}
	if strings.Contains(raw, "\\") {
		return nil, NewPolicyError(KindInvalidURL, "BACKSLASH_DISALLOWED", "URL must not contain backslashes", ErrInvalidURL)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, NewPolicyError(KindInvalidURL, "MALFORMED_URL", "URL syntax is invalid", ErrInvalidURL)
	}
	if u.User != nil {
		return nil, NewPolicyError(KindInvalidURL, "USERINFO_DISALLOWED", "URL userinfo (user:pass@host) is prohibited", ErrInvalidURL)
	}
	if strings.Contains(u.Host, "@") {
		return nil, NewPolicyError(KindInvalidURL, "USERINFO_DISALLOWED", "URL authority must not contain @", ErrInvalidURL)
	}
	if ContainsPathTraversal(u.Path) || ContainsPathTraversal(u.RawPath) || ContainsPathTraversal(u.EscapedPath()) {
		return nil, NewPolicyError(KindInvalidURL, "PATH_TRAVERSAL", "URL path traversal segments (..) are prohibited", ErrInvalidURL)
	}
	if rejectTrailingQuery && strings.Contains(raw, "?") {
		return nil, NewPolicyError(KindInvalidURL, "QUERY_DISALLOWED", "query strings are not permitted for this URL type", ErrInvalidURL)
	}
	return u, nil
}

// ResolveAndCheckPort resolves scheme default port (80/443) or validates explicit port against IPPolicy.
func ResolveAndCheckPort(scheme, rawPort string, policy IPPolicy) (uint16, error) {
	if rawPort == "" {
		if scheme == "https" {
			return 443, policy.ValidatePort(443)
		}
		return 80, policy.ValidatePort(80)
	}
	p64, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || p64 == 0 {
		return 0, NewPolicyError(KindForbiddenPort, "INVALID_PORT", "URL port must be a valid integer between 1 and 65535", ErrForbiddenPort)
	}
	port := uint16(p64)
	if err := policy.ValidatePort(port); err != nil {
		return 0, err
	}
	return port, nil
}

func validateHostAndLiteral(
	rawHost string,
	policy IPPolicy,
	isPrivateLab bool,
	labEndpoints []LabEndpoint,
	port uint16,
) (string, netip.Addr, bool, error) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(rawHost)); err == nil {
		unmapped := addr.Unmap()
		if isPrivateLab {
			if addr.Is4In6() || unmapped.Is6() {
				return "", netip.Addr{}, false, NewPolicyError(KindPrivateLabPolicy, "LAB_REQUIRES_IPV4", "private lab URL IP must be unmapped IPv4", ErrPrivateLabPolicy)
			}
			if err := policy.ValidatePrivateLabIP(unmapped); err != nil {
				return "", netip.Addr{}, false, err
			}
			if !matchesRegisteredLabEndpoint(unmapped.String(), unmapped.String(), port, labEndpoints) {
				return "", netip.Addr{}, false, NewPolicyError(KindPrivateLabPolicy, "LAB_ENDPOINT_UNREGISTERED", "target host/IP/port does not match any registered private_lab_endpoints entry", ErrPrivateLabPolicy)
			}
			return unmapped.String(), unmapped, true, nil
		}

		if err := policy.ValidatePublicIP(addr); err != nil {
			return "", netip.Addr{}, false, err
		}
		return unmapped.String(), unmapped, true, nil
	}

	normHost, err := ValidateAndNormalizeHostname(rawHost, isPrivateLab)
	if err != nil {
		return "", netip.Addr{}, false, err
	}
	if isPrivateLab {
		if len(labEndpoints) == 0 {
			return "", netip.Addr{}, false, NewPolicyError(KindPrivateLabPolicy, "LAB_ENDPOINTS_REQUIRED", "is_private_lab=true requires registered private_lab_endpoints", ErrPrivateLabPolicy)
		}
		matched := false
		for _, ep := range labEndpoints {
			if strings.EqualFold(ep.Host, normHost) && ep.Port == port {
				matched = true
				break
			}
		}
		if !matched {
			return "", netip.Addr{}, false, NewPolicyError(KindPrivateLabPolicy, "LAB_HOST_PORT_MISMATCH", "private lab URL host and port must match a registered private_lab_endpoints entry", ErrPrivateLabPolicy)
		}
	}

	return normHost, netip.Addr{}, false, nil
}

func matchesRegisteredLabEndpoint(host, ip string, port uint16, endpoints []LabEndpoint) bool {
	for _, ep := range endpoints {
		if (strings.EqualFold(ep.Host, host) || ep.IP == ip) && ep.Port == port {
			return true
		}
	}
	return false
}

// FormatCanonicalAuthority formats host or host:port with IPv6 brackets when applicable.
func FormatCanonicalAuthority(normHost, rawPort string, hasExplicitPort, isIP bool) string {
	return formatCanonicalAuthority(normHost, rawPort, hasExplicitPort, isIP)
}

func formatCanonicalAuthority(normHost, rawPort string, hasExplicitPort, isIP bool) string {
	hostPart := normHost
	if isIP && strings.Contains(normHost, ":") {
		hostPart = "[" + normHost + "]"
	}
	if hasExplicitPort {
		return net.JoinHostPort(normHost, rawPort)
	}
	return hostPart
}

// ContainsPathTraversal checks whether p contains raw or percent-encoded ".." segments.
func ContainsPathTraversal(p string) bool {
	if p == "" {
		return false
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "%2e") {
		decoded, err := url.PathUnescape(p)
		if err != nil {
			return true
		}
		p = decoded
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// LooksLikeObfuscatedIPv4 detects decimal, hex, octal, or shorthand IPv4 notations.
func LooksLikeObfuscatedIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 1 {
		return isNumericOrRadixToken(parts[0])
	}
	if len(parts) >= 2 && len(parts) <= 4 {
		allRadix := true
		hasNonDecimalOrShort := len(parts) < 4
		for _, p := range parts {
			if !isNumericOrRadixToken(p) {
				allRadix = false
				break
			}
			if strings.HasPrefix(strings.ToLower(p), "0x") || (len(p) > 1 && strings.HasPrefix(p, "0")) {
				hasNonDecimalOrShort = true
			}
		}
		if allRadix && hasNonDecimalOrShort {
			return true
		}
	}
	return false
}

func isNumericOrRadixToken(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "0x") {
		hexPart := lower[2:]
		if hexPart == "" {
			return false
		}
		for _, r := range hexPart {
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
				return false
			}
		}
		return true
	}
	for _, r := range lower {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// IsValidDNSLabel checks RFC 1123 hostname label rules.
func IsValidDNSLabel(lbl string) bool {
	return isValidDNSLabel(lbl)
}

func isValidDNSLabel(lbl string) bool {
	if len(lbl) < 1 || len(lbl) > 63 {
		return false
	}
	if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
		return false
	}
	for i := 0; i < len(lbl); i++ {
		c := lbl[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// IsReservedLocalHostname identifies localhost, Docker internal hostnames, and .internal/.local domains.
func IsReservedLocalHostname(asciiHost string, allowPrivateLabNames bool) bool {
	if asciiHost == "localhost" || strings.HasSuffix(asciiHost, ".localhost") {
		return true
	}
	if asciiHost == "host.docker.internal" || asciiHost == "gateway.docker.internal" {
		return true
	}
	if strings.HasSuffix(asciiHost, ".internal") {
		return true
	}
	if !allowPrivateLabNames && (asciiHost == "local" || strings.HasSuffix(asciiHost, ".local")) {
		return true
	}
	return false
}

func isValidGitHubSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || len(seg) > 100 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// NormalizeHostIDNA converts valid Unicode DNS labels to lowercase RFC 3492 Punycode ("xn--...").
func NormalizeHostIDNA(host string) (string, error) {
	return normalizeHostIDNA(host)
}

func normalizeHostIDNA(host string) (string, error) {
	labels := strings.Split(host, ".")
	out := make([]string, len(labels))
	for i, lbl := range labels {
		if lbl == "" {
			return "", NewPolicyError(KindInvalidHostname, "EMPTY_DNS_LABEL", "hostname must not contain empty labels", ErrInvalidHostname)
		}
		if isASCII(lbl) {
			out[i] = strings.ToLower(lbl)
			continue
		}
		puny, err := encodePunycodeLabel(strings.ToLower(lbl))
		if err != nil {
			return "", NewPolicyError(KindInvalidHostname, "INVALID_IDNA_LABEL", fmt.Sprintf("hostname contains invalid internationalized label: %v", err), ErrInvalidHostname)
		}
		out[i] = puny
	}
	return strings.Join(out, "."), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func encodePunycodeLabel(label string) (string, error) {
	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)

	runes := []rune(label)
	var out []byte
	out = append(out, "xn--"...)

	basicCount := 0
	for _, r := range runes {
		if r < 0x80 {
			c := byte(r)
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", errors.New("disallowed ASCII character in IDN label")
			}
			out = append(out, c)
			basicCount++
		} else if (!unicode.IsLetter(r) && !unicode.IsMark(r)) || (r >= 0xFF00 && r <= 0xFFEF) {
			return "", errors.New("disallowed Unicode character in IDN label")
		}
	}

	handled := basicCount
	if basicCount > 0 {
		out = append(out, '-')
	}

	n := initialN
	delta := 0
	bias := initialBias

	for handled < len(runes) {
		minCode := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < minCode {
				minCode = int(r)
			}
		}
		if minCode-n > (int(^uint(0)>>1)-delta)/(handled+1) {
			return "", errors.New("IDN label overflow")
		}
		delta += (minCode - n) * (handled + 1)
		n = minCode

		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					digit := t + (q-t)%(base-t)
					out = append(out, encodeDigit(digit))
					q = (q - t) / (base - t)
				}
				out = append(out, encodeDigit(q))
				bias = adaptBias(delta, handled+1, handled == basicCount, base, tmin, tmax, skew, damp)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}

	return string(out), nil
}

const punyDigits = "abcdefghijklmnopqrstuvwxyz0123456789"

func encodeDigit(d int) byte {
	if d < 0 || d >= len(punyDigits) {
		return 'a'
	}
	return punyDigits[d]
}

func adaptBias(delta, numPoints int, firstTime bool, base, tmin, tmax, skew, damp int) int {
	if firstTime {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((base-tmin)*tmax)/2 {
		delta /= base - tmin
		k += base
	}
	return k + (((base - tmin + 1) * delta) / (delta + skew))
}
