// Package ssrf implements SENTRIQ's canonical SSRF URL validation, IP/CIDR policy,
// private lab exact endpoint pinning, DNS resolution validation, IP-pinned TCP dialing,
// and HTTP redirect validation shared across the Control Plane and Controlled Egress Proxy.
package ssrf

import (
	"errors"
	"fmt"
)

// ErrorKind categorizes SSRF and URL validation failures for deterministic HTTP/audit mapping.
type ErrorKind string

// ValidationStage identifies which step in the egress validation pipeline rejected a request.
type ValidationStage string

const (
	// StageURL indicates rejection during basic URL syntax or structure parsing.
	StageURL ValidationStage = "url_validation"
	// StageScheme indicates rejection due to an unsupported or downgraded protocol scheme.
	StageScheme ValidationStage = "scheme_validation"
	// StageHostname indicates rejection during hostname normalization, label, or allowlist checks.
	StageHostname ValidationStage = "hostname_validation"
	// StagePort indicates rejection during TCP port parsing or forbidden-port checks.
	StagePort ValidationStage = "port_validation"
	// StageIPClassification indicates rejection during centralized IPv4/IPv6 range classification.
	StageIPClassification ValidationStage = "ip_classification"
	// StageDNSResolution indicates rejection during DNS lookup or record validation.
	StageDNSResolution ValidationStage = "dns_resolution"
	// StageSocketConnect indicates rejection during IP-pinned dial or net.Dialer.Control verification.
	StageSocketConnect ValidationStage = "socket_connect"
	// StageRedirect indicates rejection while validating an HTTP redirect hop.
	StageRedirect ValidationStage = "redirect_validation"
	// StageProxyPolicy indicates rejection due to proxy-only enforcement or proxy configuration.
	StageProxyPolicy ValidationStage = "proxy_policy"
	// StageTLS indicates rejection during TLS certificate or handshake verification.
	StageTLS ValidationStage = "tls_verification"
	// StagePrivateLab indicates rejection due to private lab CIDR or endpoint registration rules.
	StagePrivateLab ValidationStage = "private_lab_policy"
)

const (
	// KindInvalidURL indicates malformed syntax, userinfo, fragment, control chars, or traversal.
	KindInvalidURL ErrorKind = "invalid_url"
	// KindUnsupportedScheme indicates a protocol other than allowed HTTP/HTTPS.
	KindUnsupportedScheme ErrorKind = "unsupported_scheme"
	// KindInvalidHostname indicates malformed, obfuscated, or forbidden hostname syntax.
	KindInvalidHostname ErrorKind = "invalid_hostname"
	// KindForbiddenIP indicates a target or resolved address falls inside a blocked IP range.
	KindForbiddenIP ErrorKind = "forbidden_ip"
	// KindForbiddenPort indicates a target port is invalid or belongs to an internal/blocked service.
	KindForbiddenPort ErrorKind = "forbidden_port"
	// KindDNSResolution indicates DNS lookup failed or yielded no usable records.
	KindDNSResolution ErrorKind = "dns_resolution_failure"
	// KindPrivateLabPolicy indicates violation of private lab CIDR, gateway, or endpoint rules.
	KindPrivateLabPolicy ErrorKind = "private_lab_policy_violation"
	// KindRedirectBlocked indicates a redirect hop violated scheme/host/IP policy or hop limit.
	KindRedirectBlocked ErrorKind = "redirect_violation"
	// KindDialFailed indicates TCP/TLS connection to the pinned IP could not be established.
	KindDialFailed ErrorKind = "dial_failure"
	// KindTimeout indicates DNS resolution, TCP connect, or HTTP validation timed out.
	KindTimeout ErrorKind = "timeout"
)

var (
	// ErrInvalidURL indicates a syntactically invalid or unsafe URL.
	ErrInvalidURL = errors.New("ssrf: invalid URL")
	// ErrUnsupportedScheme indicates a prohibited URL scheme.
	ErrUnsupportedScheme = errors.New("ssrf: unsupported URL scheme")
	// ErrInvalidHostname indicates an invalid, obfuscated, or blocked hostname.
	ErrInvalidHostname = errors.New("ssrf: invalid hostname")
	// ErrForbiddenIP indicates a loopback, private, link-local, metadata, or internal IP.
	ErrForbiddenIP = errors.New("ssrf: forbidden destination IP address")
	// ErrForbiddenPort indicates a prohibited or out-of-range TCP port.
	ErrForbiddenPort = errors.New("ssrf: forbidden destination port")
	// ErrDNSResolution indicates DNS lookup failure or empty answer set.
	ErrDNSResolution = errors.New("ssrf: DNS resolution failed")
	// ErrPrivateLabPolicy indicates violation of Authorized Lab Target endpoint rules.
	ErrPrivateLabPolicy = errors.New("ssrf: private lab policy violation")
	// ErrRedirectBlocked indicates a redirect destination or hop count violated policy.
	ErrRedirectBlocked = errors.New("ssrf: redirect destination blocked by policy")
	// ErrDialFailed indicates connection failure to validated target socket.
	ErrDialFailed = errors.New("ssrf: failed to connect to validated target")
	// ErrTimeout indicates validation exceeded the configured deadline.
	ErrTimeout = errors.New("ssrf: target validation timed out")
)

// PolicyError wraps a canonical SSRF sentinel with safe, non-sensitive classification metadata.
type PolicyError struct {
	Stage      ValidationStage
	Kind       ErrorKind
	ReasonCode string
	Message    string
	Err        error
}

// Error formats the policy violation without exposing credentials or secrets.
func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("ssrf policy error (%s)", e.Kind)
}

// ActionableCode returns a stable `<stage>:<reason_code>` identifier suitable for diagnostics
// and audit logs without exposing sensitive network details.
func (e *PolicyError) ActionableCode() string {
	if e == nil {
		return ""
	}
	if e.Stage == "" {
		return e.ReasonCode
	}
	if e.ReasonCode == "" {
		return string(e.Stage)
	}
	return string(e.Stage) + ":" + e.ReasonCode
}

// WithStage returns a shallow copy of PolicyError annotated with stage.
func (e *PolicyError) WithStage(stage ValidationStage) *PolicyError {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Stage = stage
	return &cp
}

// Unwrap exposes the underlying sentinel error for errors.Is inspection.
func (e *PolicyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Timeout implements net.Error so callers can distinguish SSRF timeout classifications.
func (e *PolicyError) Timeout() bool {
	return e != nil && e.Kind == KindTimeout
}

// Temporary implements net.Error.
func (e *PolicyError) Temporary() bool {
	return false
}

// NewPolicyError constructs a structured PolicyError wrapping sentinel with a default stage inferred from kind.
func NewPolicyError(kind ErrorKind, reasonCode, message string, sentinel error) *PolicyError {
	return NewStagePolicyError(defaultStageForKind(kind), kind, reasonCode, message, sentinel)
}

// NewStagePolicyError constructs a structured PolicyError identifying both the validation stage and reason code.
func NewStagePolicyError(stage ValidationStage, kind ErrorKind, reasonCode, message string, sentinel error) *PolicyError {
	if stage == "" {
		stage = defaultStageForKind(kind)
	}
	return &PolicyError{
		Stage:      stage,
		Kind:       kind,
		ReasonCode: reasonCode,
		Message:    message,
		Err:        sentinel,
	}
}

func defaultStageForKind(kind ErrorKind) ValidationStage {
	switch kind {
	case KindInvalidURL:
		return StageURL
	case KindUnsupportedScheme:
		return StageScheme
	case KindInvalidHostname:
		return StageHostname
	case KindForbiddenPort:
		return StagePort
	case KindForbiddenIP:
		return StageIPClassification
	case KindDNSResolution:
		return StageDNSResolution
	case KindPrivateLabPolicy:
		return StagePrivateLab
	case KindRedirectBlocked:
		return StageRedirect
	case KindDialFailed, KindTimeout:
		return StageSocketConnect
	default:
		return StageURL
	}
}
