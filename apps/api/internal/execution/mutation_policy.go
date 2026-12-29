package execution

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

// EndpointRisk classifies the side-effect risk of a URL or DOM action independently of LLM assertions.
type EndpointRisk string

const (
	EndpointRiskSafeReadOnly      EndpointRisk = "SAFE_READ_ONLY"
	EndpointRiskSideEffectingGET  EndpointRisk = "SIDE_EFFECTING_GET"
	EndpointRiskDestructive       EndpointRisk = "DESTRUCTIVE"
	EndpointRiskUnknown           EndpointRisk = "UNKNOWN_RISK"
	EndpointRiskDeniedPolicy      EndpointRisk = "DENIED_POLICY"
)

// ElementRiskContext represents server- or worker-verified metadata about a DOM target element.
// Never populate this directly from untrusted LLM output.
type ElementRiskContext struct {
	VerifiedRisk   string // "read_only" | "safe_ui_expand" | "form_mutation" | "destructive" | "external_nav" | "auth_barrier" | "get_mutation_suspected" | ""
	TagName        string
	InputType      string
	Role           string
	AccessibleName string
	TextContent    string
	Href           string
	FormAction     string
	InsideForm     bool
}

var (
	destructivePathRe      = regexp.MustCompile(`(?i)(?:^|[/._-])(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund)(?:$|[/._-])`)
	sideEffectPathRe       = regexp.MustCompile(`(?i)(?:^|[/._-])(logout|signout|sign-out|reset|cancel|unsubscribe|approve|reject)(?:$|[/._-])`)
	unknownActionPathRe    = regexp.MustCompile(`(?i)(?:^|/)(rpc|webhook|webhooks|hooks|trigger|execute|exec|update|create|mutate|submit|apply|archive|ban|grant|impersonate)(?:$|/)`)
	destructiveLabelRe     = regexp.MustCompile(`(?i)\b(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund|cancel\s+account|close\s+account|submit|confirm\s+order|place\s+order)\b`)
	symbolicValueRefRe     = regexp.MustCompile(`^(vault|secret)://[A-Za-z0-9._:/-]+$`)
	destructiveQueryValues = map[string]struct{}{
		"delete": {}, "remove": {}, "drop": {}, "destroy": {}, "purge": {},
		"wipe": {}, "terminate": {}, "revoke": {}, "pay": {}, "purchase": {},
		"checkout": {}, "charge": {}, "transfer": {}, "refund": {},
	}
	sideEffectQueryValues = map[string]struct{}{
		"logout": {}, "signout": {}, "sign-out": {}, "reset": {},
		"cancel": {}, "unsubscribe": {}, "approve": {}, "reject": {},
	}
	mutatingQueryKeys = map[string]struct{}{
		"confirm": {}, "approve": {}, "delete": {}, "remove": {},
		"reset": {}, "cancel": {}, "logout": {}, "signout": {},
	}
	safeNavigationKeys = map[string]struct{}{
		"Tab":        {},
		"Shift+Tab":  {},
		"Escape":     {},
		"ArrowUp":    {},
		"ArrowDown":  {},
		"ArrowLeft":  {},
		"ArrowRight": {},
		"Home":       {},
		"End":        {},
		"PageUp":     {},
		"PageDown":   {},
	}
)

// IsSafeNavigationKey reports whether key is strictly in the read-only navigation key allowlist.
func IsSafeNavigationKey(key string) bool {
	_, ok := safeNavigationKeys[strings.TrimSpace(key)]
	return ok
}

// ValidateSymbolicValueRef enforces Vault/secret symbolic references (never plaintext credentials).
func ValidateSymbolicValueRef(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || len(trimmed) > 256 || strings.Contains(trimmed, "..") {
		return false
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return symbolicValueRefRe.MatchString(trimmed)
}

func matchesExcludePath(pathname string, patterns []string) bool {
	cleanPath := pathname
	if cleanPath == "" {
		cleanPath = "/"
	}
	for _, raw := range patterns {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if pat == "/*" {
			return true
		}
		if strings.HasSuffix(pat, "/*") {
			prefix := strings.TrimSuffix(pat, "/*")
			if cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(pat, cleanPath); ok {
			return true
		}
		if cleanPath == pat {
			return true
		}
	}
	return false
}

// ClassifyURLRisk classifies rawURL independently of HTTP method declarations.
// Under read_only mutation policy, ONLY EndpointRiskSafeReadOnly is allowed.
func ClassifyURLRisk(rawURL string, excludePaths []string) EndpointRisk {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return EndpointRiskUnknown
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return EndpointRiskUnknown
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return EndpointRiskDestructive
	}
	if u.Host == "" {
		return EndpointRiskUnknown
	}

	pathname := u.EscapedPath()
	if pathname == "" {
		pathname = "/"
	}
	if matchesExcludePath(pathname, excludePaths) {
		return EndpointRiskDeniedPolicy
	}

	// Destructive path segments take highest risk precedence.
	if destructivePathRe.MatchString(pathname) {
		return EndpointRiskDestructive
	}

	// Check query parameter overrides and verbs (e.g. ?_method=DELETE, ?action=delete, ?op=reset, ?confirm=true).
	q := u.Query()
	hasUnknownActionParam := false
	hasSideEffect := false
	for rawKey, vals := range q {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		if k == "_method" || k == "method" {
			for _, v := range vals {
				mv := strings.ToUpper(strings.TrimSpace(v))
				if mv == "DELETE" || mv == "PUT" || mv == "PATCH" || mv == "POST" {
					return EndpointRiskDestructive
				}
			}
		}
		if _, ok := mutatingQueryKeys[k]; ok {
			for _, v := range vals {
				lv := strings.ToLower(strings.TrimSpace(v))
				if lv != "" && lv != "0" && lv != "false" {
					if k == "delete" || k == "remove" {
						return EndpointRiskDestructive
					}
					hasSideEffect = true
				}
			}
		}
		if k == "action" || k == "op" || k == "cmd" {
			for _, v := range vals {
				lv := strings.ToLower(strings.TrimSpace(v))
				if lv == "" {
					continue
				}
				if _, ok := destructiveQueryValues[lv]; ok {
					return EndpointRiskDestructive
				}
				if _, ok := sideEffectQueryValues[lv]; ok {
					hasSideEffect = true
					continue
				}
				hasUnknownActionParam = true
			}
		}
	}

	if sideEffectPathRe.MatchString(pathname) || hasSideEffect {
		return EndpointRiskSideEffectingGET
	}
	if unknownActionPathRe.MatchString(pathname) || hasUnknownActionParam {
		return EndpointRiskUnknown
	}
	return EndpointRiskSafeReadOnly
}

// ClassifyTurnActionMutation derives mutability strictly from tool action, URL risk, key/DOM
// context, and verified policy — NEVER trusting caller/LLM-supplied cmd.IsMutating.
func ClassifyTurnActionMutation(
	cmd TurnCommand,
	elemRisk ElementRiskContext,
	excludePaths []string,
	env *planhash.AutonomousEnvelope,
) (isMutating bool, risk EndpointRisk, err error) {
	action := strings.TrimSpace(cmd.Action)
	method := strings.ToUpper(strings.TrimSpace(cmd.Method))

	switch action {
	case "stop", "capture_state", "assert", "expand_ui":
		return false, EndpointRiskSafeReadOnly, nil

	case "fill", "select":
		// fill and select are ALWAYS mutating — method="GET" or is_mutating=false NEVER downgrades them!
		return true, EndpointRiskUnknown, nil

	case "press":
		var key string
		if s, ok := cmd.Value.(string); ok {
			key = s
		}
		if !IsSafeNavigationKey(key) {
			return true, EndpointRiskUnknown, nil
		}
		if elemRisk.InsideForm && strings.EqualFold(key, "Enter") {
			return true, EndpointRiskUnknown, nil
		}
		return false, EndpointRiskSafeReadOnly, nil

	case "goto":
		targetURL := firstNonEmptyString(cmd.TargetURL, cmd.Target)
		if targetURL == "" {
			return true, EndpointRiskUnknown, fmt.Errorf("%w: goto requires target_url", ErrIPCInvalidPayload)
		}
		risk = ClassifyURLRisk(targetURL, excludePaths)
		if method != "" && method != "GET" && method != "HEAD" && method != "OPTIONS" {
			return true, risk, nil
		}
		if risk != EndpointRiskSafeReadOnly {
			return true, risk, nil
		}
		return false, EndpointRiskSafeReadOnly, nil

	case "click":
		// Fail-closed: click is mutating unless backed by verified safe metadata AND free of destructive hints.
		targetURL := firstNonEmptyString(cmd.TargetURL, elemRisk.Href, elemRisk.FormAction)
		if targetURL != "" {
			uRisk := ClassifyURLRisk(targetURL, excludePaths)
			if uRisk != EndpointRiskSafeReadOnly {
				return true, uRisk, nil
			}
		}
		combinedLabel := strings.TrimSpace(elemRisk.AccessibleName + " " + elemRisk.TextContent + " " + cmd.Target)
		if destructiveLabelRe.MatchString(combinedLabel) {
			return true, EndpointRiskDestructive, nil
		}
		inputType := strings.ToLower(strings.TrimSpace(elemRisk.InputType))
		if inputType == "submit" || inputType == "reset" || elemRisk.InsideForm {
			return true, EndpointRiskUnknown, nil
		}
		vRisk := strings.ToLower(strings.TrimSpace(elemRisk.VerifiedRisk))
		if vRisk == "read_only" || vRisk == "safe_ui_expand" {
			return false, EndpointRiskSafeReadOnly, nil
		}
		if vRisk == "destructive" {
			return true, EndpointRiskDestructive, nil
		}
		// Unverified click element fails closed as mutating.
		return true, EndpointRiskUnknown, nil

	case "authenticate":
		acct := strings.TrimSpace(cmd.AccountID)
		if acct == "" {
			return false, EndpointRiskUnknown, fmt.Errorf("%w: authenticate requires non-empty authorized account_id", ErrIPCInvalidPayload)
		}
		if !ValidateSymbolicValueRef(cmd.ValueRef) {
			return false, EndpointRiskUnknown, fmt.Errorf("%w: authenticate requires valid symbolic value_ref (vault:// or secret://)", ErrIPCInvalidPayload)
		}
		if cmd.Value != nil {
			return false, EndpointRiskUnknown, fmt.Errorf("%w: authenticate forbids plaintext value payload", ErrIPCInvalidPayload)
		}
		if env != nil {
			authorized := false
			normAcct := strings.ToLower(acct)
			for _, allowed := range env.AuthorizedAccountIDs {
				if strings.ToLower(strings.TrimSpace(allowed)) == normAcct {
					authorized = true
					break
				}
			}
			if !authorized {
				return false, EndpointRiskDeniedPolicy, fmt.Errorf("%w: authenticate account_id %q is outside authorized_account_ids", planhash.ErrEnvelopeExpansionRequiresApproval, acct)
			}
		}
		return false, EndpointRiskSafeReadOnly, nil

	default:
		return true, EndpointRiskUnknown, fmt.Errorf("%w: unsupported turn action %q", ErrIPCInvalidPayload, action)
	}
}
