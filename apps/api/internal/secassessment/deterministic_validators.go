package secassessment

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ValidationOutcome identifies deterministic non-destructive validator verdicts.
// Note: VALIDATED_SIGNAL feeds Stage 3 evidence validation; it NEVER mints Stage 4 human CONFIRMED.
const (
	ValOutcomeSignal       = "VALIDATED_SIGNAL"
	ValOutcomeNotRepro     = "NOT_REPRODUCIBLE"
	ValOutcomeInsufficient = "INSUFFICIENT_EVIDENCE"
	ValOutcomeBlockedScope = "BLOCKED_SCOPE"
	ValStatusImplemented   = "VALIDATION_IMPLEMENTED"

	// Canonical Stage 3 deterministic validation statuses surfaced over the API.
	DetStatusValidated         = "VALIDATED"
	DetStatusNotValidated      = "NOT_VALIDATED"
	DetStatusInconclusive      = "INCONCLUSIVE"
	DetStatusNeedsManualReview = "NEEDS_MANUAL_REVIEW"
	DetStatusError             = "ERROR"
)

// ValidatorDescriptor documents the honest implementation status of one deterministic validator
// without modifying the frozen E7-T04-1 vulnintel catalog files.
type ValidatorDescriptor struct {
	ValidatorID          string `json:"validator_id"`
	Category             string `json:"category"`
	RequiresPrivateLab   bool   `json:"requires_private_lab"`
	NonDestructiveOnly   bool   `json:"non_destructive_only"`
	ImplementationStatus string `json:"implementation_status"`
	Description          string `json:"description"`
}

// DeterministicValidatorCatalog lists the exact 8 non-destructive validators implemented in v1.
// All other vulnintel catalog classes remain honestly at DETECTION_SUPPORTED / DOCUMENTED / UNSUPPORTED.
func DeterministicValidatorCatalog() []ValidatorDescriptor {
	return []ValidatorDescriptor{
		{ValidatorID: "security_headers", Category: "misconfiguration", RequiresPrivateLab: false, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Validates missing/weak HTTP response security headers (CSP, XCTO, XFO, Referrer-Policy, Permissions-Policy, HSTS on HTTPS)."},
		{ValidatorID: "cookie_attributes", Category: "session", RequiresPrivateLab: false, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Checks session Set-Cookie headers for HttpOnly, Secure (HTTPS), and SameSite attributes."},
		{ValidatorID: "cors_misconfiguration", Category: "misconfiguration", RequiresPrivateLab: false, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Checks arbitrary Origin reflection combined with Access-Control-Allow-Credentials: true."},
		{ValidatorID: "redirect_behavior", Category: "redirect", RequiresPrivateLab: false, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Checks Location redirect targets against approved host allowlist."},
		{ValidatorID: "reflected_marker", Category: "input_reflection", RequiresPrivateLab: true, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Checks benign alphanumeric marker reflection in text/html responses (zero script/exploit payload)."},
		{ValidatorID: "http_methods", Category: "misconfiguration", RequiresPrivateLab: true, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Checks OPTIONS Allow/ACAM headers for exposed TRACE/PUT/DELETE methods."},
		{ValidatorID: "tls_config", Category: "crypto", RequiresPrivateLab: false, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Checks supplied TLS version, certificate expiry, and hostname match evidence."},
		{ValidatorID: "authz_multi_account", Category: "authz", RequiresPrivateLab: true, NonDestructiveOnly: true, ImplementationStatus: ValStatusImplemented, Description: "Compares authorized lab account A vs account B responses on non-public resources for IDOR/BOLA signals."},
	}
}

// ValidatorInput supplies reproducible evidence & policy preconditions to a deterministic validator.
type ValidatorInput struct {
	ValidatorID      string            `json:"validator_id"`
	TargetURL        string            `json:"target_url"`
	ApprovedHosts    []string          `json:"approved_hosts"`
	ScopeVerified    bool              `json:"scope_verified"`
	ApprovalVerified bool              `json:"approval_verified"`
	IsPrivateLab     bool              `json:"is_private_lab"`
	Headers          map[string]string `json:"headers,omitempty"`
	SetCookies       []string          `json:"set_cookies,omitempty"`
	ProbeOrigin      string            `json:"probe_origin,omitempty"`
	RedirectLocation string            `json:"redirect_location,omitempty"`
	StatusCode       int               `json:"status_code,omitempty"`
	ProbeMarker      string            `json:"probe_marker,omitempty"`
	ResponseBody     string            `json:"response_body,omitempty"`
	ContentType      string            `json:"content_type,omitempty"`
	TLS              *TLSEvidence      `json:"tls,omitempty"`
	AuthZ            *AuthZEvidence    `json:"authz,omitempty"`
	Now              time.Time         `json:"now,omitempty"`
}

// TLSEvidence carries captured TLS handshake metadata for offline verification.
type TLSEvidence struct {
	ProtocolVersion string    `json:"protocol_version"` // e.g. TLS1.2, TLS1.3, TLS1.1
	CertNotAfter    time.Time `json:"cert_not_after"`
	HostnameMatched bool      `json:"hostname_matched"`
}

// AuthZEvidence compares responses from two authorized lab accounts on the same resource.
type AuthZEvidence struct {
	ResourcePath      string `json:"resource_path"`
	IsPublicResource  bool   `json:"is_public_resource"`
	AccountA          string `json:"account_a"`
	AccountB          string `json:"account_b"`
	AccountAStatus    int    `json:"account_a_status"`
	AccountBStatus    int    `json:"account_b_status"`
	AccountABodySHA   string `json:"account_a_body_sha256"`
	AccountBBodySHA   string `json:"account_b_body_sha256"`
	PrivateMarkerSeen bool   `json:"private_marker_seen"`
}

// ValidatorOutput is the reproducible, non-LLM result produced by RunDeterministicValidator.
type ValidatorOutput struct {
	ValidatorID          string   `json:"validator_id"`
	ImplementationStatus string   `json:"implementation_status"`
	Outcome              string   `json:"outcome"`
	ValidationStatus     string   `json:"validation_status"`
	ExpectedBehavior     string   `json:"expected_behavior"`
	ActualBehavior       string   `json:"actual_behavior"`
	Evidence             []string `json:"evidence"`
	FalsePositiveNotes   string   `json:"false_positive_notes,omitempty"`
	RequiresHumanReview  bool     `json:"requires_human_review"`
	EvidenceSHA256       string   `json:"evidence_sha256"`
}

// RunDeterministicValidator evaluates one of the 8 non-destructive validators with strict scope
// preconditions and honest false-positive handling. Never claims Stage 4 human confirmation.
func RunDeterministicValidator(in ValidatorInput) ValidatorOutput {
	out := ValidatorOutput{
		ValidatorID:          strings.ToLower(strings.TrimSpace(in.ValidatorID)),
		ImplementationStatus: ValStatusImplemented,
		Outcome:              ValOutcomeInsufficient,
		Evidence:             []string{},
		RequiresHumanReview:  true,
	}
	if !in.ScopeVerified || !in.ApprovalVerified {
		out.Outcome = ValOutcomeBlockedScope
		out.ActualBehavior = "scope_verified and approval_verified preconditions are not both satisfied"
		return finalizeValidatorOutput(out)
	}

	switch out.ValidatorID {
	case "security_headers":
		out = validateSecurityHeaders(in, out)
	case "cookie_attributes":
		out = validateCookieAttributes(in, out)
	case "cors_misconfiguration":
		out = validateCORS(in, out)
	case "redirect_behavior":
		out = validateRedirect(in, out)
	case "reflected_marker":
		if !in.IsPrivateLab {
			out.Outcome = ValOutcomeBlockedScope
			out.ActualBehavior = "reflected_marker probe requires is_private_lab=true"
		} else {
			out = validateReflectedMarker(in, out)
		}
	case "http_methods":
		if !in.IsPrivateLab {
			out.Outcome = ValOutcomeBlockedScope
			out.ActualBehavior = "http_methods active check requires is_private_lab=true"
		} else {
			out = validateHTTPMethods(in, out)
		}
	case "tls_config":
		out = validateTLSConfig(in, out)
	case "authz_multi_account":
		if !in.IsPrivateLab {
			out.Outcome = ValOutcomeBlockedScope
			out.ActualBehavior = "authz_multi_account comparison requires is_private_lab=true"
		} else {
			out = validateAuthZMultiAccount(in, out)
		}
	default:
		out.ImplementationStatus = "UNSUPPORTED"
		out.Outcome = ValOutcomeInsufficient
		out.ActualBehavior = fmt.Sprintf("unknown deterministic validator %q", in.ValidatorID)
	}
	return finalizeValidatorOutput(out)
}

func mapOutcomeToValidationStatus(implStatus, outcome string) string {
	if implStatus == "UNSUPPORTED" {
		return DetStatusError
	}
	switch outcome {
	case ValOutcomeSignal:
		return DetStatusValidated
	case ValOutcomeNotRepro:
		return DetStatusNotValidated
	case ValOutcomeInsufficient:
		return DetStatusInconclusive
	case ValOutcomeBlockedScope:
		return DetStatusNeedsManualReview
	default:
		return DetStatusError
	}
}

func finalizeValidatorOutput(out ValidatorOutput) ValidatorOutput {
	if out.ValidationStatus == "" {
		out.ValidationStatus = mapOutcomeToValidationStatus(out.ImplementationStatus, out.Outcome)
	}
	raw, _ := json.Marshal(out)
	sum := sha256.Sum256(raw)
	out.EvidenceSHA256 = hex.EncodeToString(sum[:])
	return out
}

func getHeaderCI(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func validateSecurityHeaders(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "Responses include CSP, X-Content-Type-Options: nosniff, X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy, and HSTS on HTTPS."
	if len(in.Headers) == 0 {
		out.ActualBehavior = "no HTTP response headers supplied"
		return out
	}
	u, _ := url.Parse(in.TargetURL)
	isHTTPS := u != nil && strings.EqualFold(u.Scheme, "https")
	var missing []string
	for _, hdr := range []string{"content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"} {
		if getHeaderCI(in.Headers, hdr) == "" {
			missing = append(missing, hdr)
		}
	}
	if isHTTPS && getHeaderCI(in.Headers, "strict-transport-security") == "" {
		missing = append(missing, "strict-transport-security")
	}
	if len(missing) == 0 {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = "all required security headers are present"
		return out
	}
	out.Outcome = ValOutcomeSignal
	out.ActualBehavior = "missing security headers: " + strings.Join(missing, ", ")
	out.Evidence = append(out.Evidence, "missing_headers="+strings.Join(missing, ","))
	out.FalsePositiveNotes = "API-only JSON endpoints may legitimately omit X-Frame-Options or CSP if never rendered as HTML."
	return out
}

func validateCookieAttributes(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "Session/auth cookies include HttpOnly, SameSite, and Secure (when served over HTTPS)."
	if len(in.SetCookies) == 0 {
		out.ActualBehavior = "no Set-Cookie headers present"
		return out
	}
	u, _ := url.Parse(in.TargetURL)
	isHTTPS := u != nil && strings.EqualFold(u.Scheme, "https")
	var issues []string
	for _, sc := range in.SetCookies {
		lower := strings.ToLower(sc)
		name, _, _ := strings.Cut(sc, "=")
		name = strings.TrimSpace(name)
		// Avoid false positives on clearly non-session UI preference cookies.
		if strings.Contains(strings.ToLower(name), "theme") || strings.Contains(strings.ToLower(name), "lang") {
			continue
		}
		var miss []string
		if !strings.Contains(lower, "httponly") {
			miss = append(miss, "HttpOnly")
		}
		if !strings.Contains(lower, "samesite") {
			miss = append(miss, "SameSite")
		}
		if isHTTPS && !strings.Contains(lower, "secure") {
			miss = append(miss, "Secure")
		}
		if len(miss) > 0 {
			issues = append(issues, fmt.Sprintf("%s missing [%s]", name, strings.Join(miss, ",")))
		}
	}
	if len(issues) == 0 {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = "inspected session cookies enforce required security attributes"
		return out
	}
	out.Outcome = ValOutcomeSignal
	out.ActualBehavior = strings.Join(issues, "; ")
	out.Evidence = append(out.Evidence, issues...)
	out.FalsePositiveNotes = "Verify whether flagged cookies carry authentication/session state versus non-sensitive client preferences."
	return out
}

func validateCORS(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "Cross-origin responses do not reflect arbitrary untrusted Origins together with Access-Control-Allow-Credentials: true."
	acao := getHeaderCI(in.Headers, "access-control-allow-origin")
	acac := strings.EqualFold(getHeaderCI(in.Headers, "access-control-allow-credentials"), "true")
	probe := strings.TrimSpace(in.ProbeOrigin)
	if acao == "" || probe == "" {
		out.ActualBehavior = "missing Access-Control-Allow-Origin or probe_origin evidence"
		return out
	}
	if strings.EqualFold(acao, probe) && acac {
		out.Outcome = ValOutcomeSignal
		out.ActualBehavior = fmt.Sprintf("arbitrary origin %q reflected with Access-Control-Allow-Credentials: true", probe)
		out.Evidence = append(out.Evidence, "acao="+acao, "acac=true")
		return out
	}
	out.Outcome = ValOutcomeNotRepro
	out.ActualBehavior = fmt.Sprintf("no credentialed arbitrary origin reflection (acao=%q, acac=%t)", acao, acac)
	out.FalsePositiveNotes = "Wildcard '*' without credentials on public read-only resources is not a credentialed CORS vulnerability."
	return out
}

func validateRedirect(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "HTTP redirects remain relative or target explicitly approved hosts only."
	loc := strings.TrimSpace(in.RedirectLocation)
	if loc == "" {
		loc = getHeaderCI(in.Headers, "location")
	}
	if loc == "" {
		out.ActualBehavior = "no redirect Location header present"
		return out
	}
	u, err := url.Parse(loc)
	if err != nil {
		out.ActualBehavior = "malformed Location header"
		return out
	}
	if u.Host == "" {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = "redirect uses relative path within same origin"
		return out
	}
	host := strings.ToLower(u.Hostname())
	allowed := false
	for _, ah := range in.ApprovedHosts {
		if strings.EqualFold(strings.TrimSpace(ah), host) {
			allowed = true
			break
		}
	}
	if allowed {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = fmt.Sprintf("redirect target host %q is within approved scope", host)
		return out
	}
	out.Outcome = ValOutcomeSignal
	out.ActualBehavior = fmt.Sprintf("redirect target host %q leaves approved scope", host)
	out.Evidence = append(out.Evidence, "location_host="+host)
	out.FalsePositiveNotes = "Confirm whether redirect to external identity provider (e.g., SSO/OAuth) is intentional."
	return out
}

func validateReflectedMarker(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "Benign alphanumeric marker is absent or properly escaped and does not prove script execution."
	marker := strings.TrimSpace(in.ProbeMarker)
	if marker == "" || in.ResponseBody == "" {
		out.ActualBehavior = "missing probe_marker or response_body evidence"
		return out
	}
	ct := strings.ToLower(in.ContentType)
	if ct == "" {
		ct = strings.ToLower(getHeaderCI(in.Headers, "content-type"))
	}
	if !strings.Contains(ct, "text/html") {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = fmt.Sprintf("response content-type %q is not text/html", ct)
		out.FalsePositiveNotes = "Reflection in JSON/plain-text responses with X-Content-Type-Options: nosniff is typically non-executable."
		return out
	}
	if strings.Contains(in.ResponseBody, marker) {
		out.Outcome = ValOutcomeSignal
		out.ActualBehavior = "benign marker reflected in text/html response body (manual context verification required before XSS confirmation)"
		out.Evidence = append(out.Evidence, "marker_reflected=true", "content_type="+ct)
		return out
	}
	out.Outcome = ValOutcomeNotRepro
	out.ActualBehavior = "probe marker was not reflected in text/html response body"
	return out
}

func validateHTTPMethods(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "Potentially unsafe HTTP methods (TRACE, PUT, DELETE) are not unnecessarily advertised on general endpoints."
	raw := getHeaderCI(in.Headers, "allow")
	if raw == "" {
		raw = getHeaderCI(in.Headers, "access-control-allow-methods")
	}
	if raw == "" {
		out.ActualBehavior = "no Allow or Access-Control-Allow-Methods header present"
		return out
	}
	var risky []string
	for _, m := range strings.Split(strings.ToUpper(raw), ",") {
		mm := strings.TrimSpace(m)
		if mm == "TRACE" || mm == "PUT" || mm == "DELETE" {
			if !slices.Contains(risky, mm) {
				risky = append(risky, mm)
			}
		}
	}
	if len(risky) == 0 {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = "only safe HTTP methods advertised: " + raw
		return out
	}
	out.Outcome = ValOutcomeSignal
	out.ActualBehavior = "risky HTTP methods advertised: " + strings.Join(risky, ", ")
	out.Evidence = append(out.Evidence, "methods="+strings.Join(risky, ","))
	out.FalsePositiveNotes = "REST API endpoints intentionally supporting authenticated PUT/DELETE are not vulnerable unless missing authorization."
	return out
}

func validateTLSConfig(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "HTTPS endpoints negotiate TLS 1.2+ with an unexpired, hostname-matching certificate."
	if in.TLS == nil {
		out.ActualBehavior = "no TLS handshake/certificate evidence supplied"
		return out
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var issues []string
	ver := strings.ToUpper(strings.TrimSpace(in.TLS.ProtocolVersion))
	if ver != "TLS1.2" && ver != "TLS1.3" && ver != "TLS 1.2" && ver != "TLS 1.3" {
		issues = append(issues, "weak_tls_version="+ver)
	}
	if !in.TLS.CertNotAfter.IsZero() && in.TLS.CertNotAfter.Before(now) {
		issues = append(issues, "certificate_expired")
	}
	if !in.TLS.HostnameMatched {
		issues = append(issues, "hostname_mismatch")
	}
	if len(issues) == 0 {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = fmt.Sprintf("TLS configuration satisfies baseline (%s)", ver)
		return out
	}
	out.Outcome = ValOutcomeSignal
	out.ActualBehavior = "TLS baseline issues detected: " + strings.Join(issues, ", ")
	out.Evidence = append(out.Evidence, issues...)
	return out
}

func validateAuthZMultiAccount(in ValidatorInput, out ValidatorOutput) ValidatorOutput {
	out.ExpectedBehavior = "Authorized lab account B must not receive account A's private resource content (expect 403/404 or distinct non-private response)."
	az := in.AuthZ
	if az == nil || strings.TrimSpace(az.AccountA) == "" || strings.TrimSpace(az.AccountB) == "" || az.AccountA == az.AccountB {
		out.ActualBehavior = "requires distinct authorized lab account_a and account_b evidence"
		return out
	}
	if az.IsPublicResource {
		out.Outcome = ValOutcomeNotRepro
		out.ActualBehavior = "resource is explicitly marked public; matching responses are expected"
		out.FalsePositiveNotes = "Skipped IDOR signal on public endpoint."
		return out
	}
	if az.AccountAStatus >= 200 && az.AccountAStatus < 300 && az.AccountBStatus >= 200 && az.AccountBStatus < 300 &&
		((az.AccountABodySHA != "" && az.AccountABodySHA == az.AccountBBodySHA) || az.PrivateMarkerSeen) {
		out.Outcome = ValOutcomeSignal
		out.ActualBehavior = fmt.Sprintf("account B accessed %s (HTTP %d) matching account A private response", az.ResourcePath, az.AccountBStatus)
		out.Evidence = append(out.Evidence, "resource="+az.ResourcePath, fmt.Sprintf("status_a=%d", az.AccountAStatus), fmt.Sprintf("status_b=%d", az.AccountBStatus))
		return out
	}
	out.Outcome = ValOutcomeNotRepro
	out.ActualBehavior = fmt.Sprintf("account B denied or received distinct response (a=%d, b=%d)", az.AccountAStatus, az.AccountBStatus)
	return out
}
