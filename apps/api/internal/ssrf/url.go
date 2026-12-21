package ssrf

import (
	"net/url"

	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

const maxHostnameLen = sharedssrf.MaxHostnameLen

// CanonicalTarget holds the validated, canonicalized representation of a website
// or GitHub repository URL without silently mutating destination semantics.
type CanonicalTarget = sharedssrf.CanonicalTarget

// ValidateWebsiteURL strictly validates and canonicalizes a web_url target against
// SSRF syntactic policies and private lab rules.
func ValidateWebsiteURL(raw string, policy IPPolicy, isPrivateLab bool, labEndpoints []LabEndpoint) (CanonicalTarget, error) {
	return sharedssrf.ValidateWebsiteURL(raw, policy, isPrivateLab, labEndpoints)
}

// ValidateGitHubRepoURL strictly enforces `https://github.com/<owner>/<repo>`
// with zero userinfo, query, fragment, traversal, or non-HTTPS port.
func ValidateGitHubRepoURL(raw string) (CanonicalTarget, error) {
	return sharedssrf.ValidateGitHubRepoURL(raw)
}

// ValidateAndNormalizeHostname validates hostname length, label rules, rejects
// IP obfuscation forms and local names (unless allowed for registered private lab),
// and applies RFC 3492 Punycode normalization for Unicode labels.
func ValidateAndNormalizeHostname(rawHost string, allowPrivateLabNames bool) (string, error) {
	return sharedssrf.ValidateAndNormalizeHostname(rawHost, allowPrivateLabNames)
}

func parseAndVerifyBasicURL(raw string, rejectTrailingQuery bool) (*url.URL, error) {
	return sharedssrf.ParseAndVerifyBasicURL(raw, rejectTrailingQuery)
}

func looksLikeObfuscatedIPv4(host string) bool {
	return sharedssrf.LooksLikeObfuscatedIPv4(host)
}

func formatCanonicalAuthority(normHost, rawPort string, hasExplicitPort, isIP bool) string {
	return sharedssrf.FormatCanonicalAuthority(normHost, rawPort, hasExplicitPort, isIP)
}

func normalizeHostIDNA(host string) (string, error) {
	return sharedssrf.NormalizeHostIDNA(host)
}

func isValidDNSLabel(lbl string) bool {
	return sharedssrf.IsValidDNSLabel(lbl)
}
