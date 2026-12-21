// Package ssrf adapts SENTRIQ's shared SSRF policy engine (packages/ssrf) for Control Plane
// target validation, redirect guards, and local AI endpoint isolation.
package ssrf

import sharedssrf "github.com/sentriq/sentriq/packages/ssrf"

// ErrorKind categorizes SSRF and URL validation failures for deterministic HTTP/audit mapping.
type ErrorKind = sharedssrf.ErrorKind

// ValidationStage identifies which step in the egress validation pipeline rejected a request.
type ValidationStage = sharedssrf.ValidationStage

const (
	// StageURL indicates rejection during basic URL syntax or structure parsing.
	StageURL = sharedssrf.StageURL
	// StageScheme indicates rejection due to an unsupported or downgraded protocol scheme.
	StageScheme = sharedssrf.StageScheme
	// StageHostname indicates rejection during hostname normalization, label, or allowlist checks.
	StageHostname = sharedssrf.StageHostname
	// StagePort indicates rejection during TCP port parsing or forbidden-port checks.
	StagePort = sharedssrf.StagePort
	// StageIPClassification indicates rejection during centralized IPv4/IPv6 range classification.
	StageIPClassification = sharedssrf.StageIPClassification
	// StageDNSResolution indicates rejection during DNS lookup or record validation.
	StageDNSResolution = sharedssrf.StageDNSResolution
	// StageSocketConnect indicates rejection during IP-pinned dial or net.Dialer.Control verification.
	StageSocketConnect = sharedssrf.StageSocketConnect
	// StageRedirect indicates rejection while validating an HTTP redirect hop.
	StageRedirect = sharedssrf.StageRedirect
	// StageProxyPolicy indicates rejection due to proxy-only enforcement or proxy configuration.
	StageProxyPolicy = sharedssrf.StageProxyPolicy
	// StageTLS indicates rejection during TLS certificate or handshake verification.
	StageTLS = sharedssrf.StageTLS
	// StagePrivateLab indicates rejection due to private lab CIDR or endpoint registration rules.
	StagePrivateLab = sharedssrf.StagePrivateLab
)

const (
	// KindInvalidURL indicates malformed syntax, userinfo, fragment, control chars, or traversal.
	KindInvalidURL = sharedssrf.KindInvalidURL
	// KindUnsupportedScheme indicates a protocol other than allowed HTTP/HTTPS.
	KindUnsupportedScheme = sharedssrf.KindUnsupportedScheme
	// KindInvalidHostname indicates malformed, obfuscated, or forbidden hostname syntax.
	KindInvalidHostname = sharedssrf.KindInvalidHostname
	// KindForbiddenIP indicates a target or resolved address falls inside a blocked IP range.
	KindForbiddenIP = sharedssrf.KindForbiddenIP
	// KindForbiddenPort indicates a target port is invalid or belongs to an internal/blocked service.
	KindForbiddenPort = sharedssrf.KindForbiddenPort
	// KindDNSResolution indicates DNS lookup failed or yielded no usable records.
	KindDNSResolution = sharedssrf.KindDNSResolution
	// KindPrivateLabPolicy indicates violation of private lab CIDR, gateway, or endpoint rules.
	KindPrivateLabPolicy = sharedssrf.KindPrivateLabPolicy
	// KindRedirectBlocked indicates a redirect hop violated scheme/host/IP policy or hop limit.
	KindRedirectBlocked = sharedssrf.KindRedirectBlocked
	// KindDialFailed indicates TCP/TLS connection to the pinned IP could not be established.
	KindDialFailed = sharedssrf.KindDialFailed
	// KindTimeout indicates DNS resolution, TCP connect, or HTTP validation timed out.
	KindTimeout = sharedssrf.KindTimeout
)

var (
	// ErrInvalidURL indicates a syntactically invalid or unsafe URL.
	ErrInvalidURL = sharedssrf.ErrInvalidURL
	// ErrUnsupportedScheme indicates a prohibited URL scheme.
	ErrUnsupportedScheme = sharedssrf.ErrUnsupportedScheme
	// ErrInvalidHostname indicates an invalid, obfuscated, or blocked hostname.
	ErrInvalidHostname = sharedssrf.ErrInvalidHostname
	// ErrForbiddenIP indicates a loopback, private, link-local, metadata, or internal IP.
	ErrForbiddenIP = sharedssrf.ErrForbiddenIP
	// ErrForbiddenPort indicates a prohibited or out-of-range TCP port.
	ErrForbiddenPort = sharedssrf.ErrForbiddenPort
	// ErrDNSResolution indicates DNS lookup failure or empty answer set.
	ErrDNSResolution = sharedssrf.ErrDNSResolution
	// ErrPrivateLabPolicy indicates violation of Authorized Lab Target endpoint rules.
	ErrPrivateLabPolicy = sharedssrf.ErrPrivateLabPolicy
	// ErrRedirectBlocked indicates a redirect destination or hop count violated policy.
	ErrRedirectBlocked = sharedssrf.ErrRedirectBlocked
	// ErrDialFailed indicates connection failure to validated target socket.
	ErrDialFailed = sharedssrf.ErrDialFailed
	// ErrTimeout indicates validation exceeded the configured deadline.
	ErrTimeout = sharedssrf.ErrTimeout
)

// PolicyError wraps a canonical SSRF sentinel with safe, non-sensitive classification metadata.
type PolicyError = sharedssrf.PolicyError

func newPolicyError(kind ErrorKind, reasonCode, message string, sentinel error) *PolicyError {
	return sharedssrf.NewPolicyError(kind, reasonCode, message, sentinel)
}

func newStagePolicyError(stage ValidationStage, kind ErrorKind, reasonCode, message string, sentinel error) *PolicyError {
	return sharedssrf.NewStagePolicyError(stage, kind, reasonCode, message, sentinel)
}
