package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// ToolSpec defines one entry in the closed ADR-017 Tool Registry allowlist.
type ToolSpec struct {
	Name              string
	IdempotentRO      bool // eligible for max 1 read-only tool retry on a NEW seq
	RequiresTargetURL bool
	RequiresAuth      bool
}

var (
	destructivePathRe   = regexp.MustCompile(`(?i)(?:^|[/._-])(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund)(?:$|[/._-])`)
	sideEffectPathRe    = regexp.MustCompile(`(?i)(?:^|[/._-])(logout|signout|sign-out|reset|cancel|unsubscribe|approve|reject)(?:$|[/._-])`)
	unknownActionPathRe = regexp.MustCompile(`(?i)(?:^|/)(rpc|webhook|webhooks|hooks|trigger|execute|exec|update|create|mutate|submit|apply|archive|ban|grant|impersonate)(?:$|/)`)
	destructiveLabelRe  = regexp.MustCompile(`(?i)\b(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund|cancel\s+account|close\s+account|submit|confirm\s+order|place\s+order)\b`)
	symbolicValueRefRe  = regexp.MustCompile(`^(vault|secret)://[A-Za-z0-9._:/-]+$`)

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
		"Tab": {}, "Shift+Tab": {}, "Escape": {},
		"ArrowUp": {}, "ArrowDown": {}, "ArrowLeft": {}, "ArrowRight": {},
		"Home": {}, "End": {}, "PageUp": {}, "PageDown": {},
	}
)

// ToolRegistry holds the immutable closed allowlist of exactly 10 ADR-017 tools.
type ToolRegistry struct {
	specs map[string]ToolSpec
}

// NewDefaultToolRegistry builds the strict closed allowlist (no shell, no curl/fetch, no eval).
func NewDefaultToolRegistry() *ToolRegistry {
	return &ToolRegistry{
		specs: map[string]ToolSpec{
			"goto":          {Name: "goto", IdempotentRO: true, RequiresTargetURL: true},
			"click":         {Name: "click", IdempotentRO: false},
			"fill":          {Name: "fill", IdempotentRO: false},
			"select":        {Name: "select", IdempotentRO: false},
			"press":         {Name: "press", IdempotentRO: false},
			"expand_ui":     {Name: "expand_ui", IdempotentRO: true},
			"assert":        {Name: "assert", IdempotentRO: true},
			"capture_state": {Name: "capture_state", IdempotentRO: true},
			"authenticate":  {Name: "authenticate", IdempotentRO: false, RequiresAuth: true},
			"stop":          {Name: "stop", IdempotentRO: false},
		},
	}
}

// Lookup returns the ToolSpec if name is in the closed allowlist.
func (r *ToolRegistry) Lookup(name string) (ToolSpec, bool) {
	spec, ok := r.specs[strings.TrimSpace(name)]
	return spec, ok
}

// ParseModelDecision strictly parses a single JSON decision object from raw LLM text.
// Rejects unknown fields (including mutation_policy), trailing garbage, markdown wrappers,
// invalid schema_version, and tools outside the closed allowlist.
func (r *ToolRegistry) ParseModelDecision(raw string) (ModelDecision, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ModelDecision{}, fmt.Errorf("%w: output must be a single JSON object", ErrInvalidModelDecision)
	}
	var decObj ModelDecision
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decObj); err != nil {
		return ModelDecision{}, fmt.Errorf("%w: %v", ErrInvalidModelDecision, err)
	}
	if dec.More() {
		return ModelDecision{}, fmt.Errorf("%w: unexpected trailing content", ErrInvalidModelDecision)
	}
	if strings.TrimSpace(decObj.SchemaVersion) != ToolCallSchemaVersion {
		return ModelDecision{}, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidModelDecision, decObj.SchemaVersion)
	}
	action := strings.TrimSpace(decObj.Action)
	if _, ok := r.Lookup(action); !ok {
		return ModelDecision{}, fmt.Errorf("%w: %q", ErrToolNotAllowed, action)
	}
	decObj.Action = action
	if action == "stop" && strings.TrimSpace(decObj.StopReason) == "" {
		decObj.StopReason = "MODEL_STOP"
	}
	return decObj, nil
}

// IsSafeNavigationKey reports whether key is strictly in the safe read-only navigation key set.
func IsSafeNavigationKey(key string) bool {
	_, ok := safeNavigationKeys[strings.TrimSpace(key)]
	return ok
}

// ValidateSymbolicValueRef enforces vault:// or secret:// symbolic references only.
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

func matchesPath(pathname string, patterns []string) bool {
	clean := pathname
	if clean == "" {
		clean = "/"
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
			if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(pat, clean); ok {
			return true
		}
		if clean == pat {
			return true
		}
	}
	return false
}

// ClassifyURLRisk classifies rawURL identically to apps/api/internal/execution/mutation_policy.go
// and workers/automation-playwright/src/mutation-policy.ts.
func ClassifyURLRisk(rawURL string, excludePaths []string) EndpointRisk {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return RiskUnknown
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return RiskUnknown
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return RiskDestructive
	}
	if u.Host == "" {
		return RiskUnknown
	}
	pathname := u.EscapedPath()
	if pathname == "" {
		pathname = "/"
	}
	if matchesPath(pathname, excludePaths) {
		return RiskDeniedPolicy
	}
	if destructivePathRe.MatchString(pathname) {
		return RiskDestructive
	}
	hasSideEffect := false
	hasUnknownAction := false
	for rawKey, vals := range u.Query() {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		if k == "_method" || k == "method" {
			for _, v := range vals {
				mv := strings.ToUpper(strings.TrimSpace(v))
				if mv == "DELETE" || mv == "PUT" || mv == "PATCH" || mv == "POST" {
					return RiskDestructive
				}
			}
		}
		if _, ok := mutatingQueryKeys[k]; ok {
			for _, v := range vals {
				lv := strings.ToLower(strings.TrimSpace(v))
				if lv != "" && lv != "0" && lv != "false" {
					if k == "delete" || k == "remove" {
						return RiskDestructive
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
					return RiskDestructive
				}
				if _, ok := sideEffectQueryValues[lv]; ok {
					hasSideEffect = true
					continue
				}
				hasUnknownAction = true
			}
		}
	}
	if sideEffectPathRe.MatchString(pathname) || hasSideEffect {
		return RiskSideEffectingGET
	}
	if unknownActionPathRe.MatchString(pathname) || hasUnknownAction {
		return RiskUnknown
	}
	return RiskSafeReadOnly
}

// AuthorizeDecision independently validates a parsed ModelDecision against the closed Tool Registry,
// verified element metadata, URL risk classification, and immutable EnvelopeSnapshot.
// NEVER trusts ModelDecision.IsMutating!
func (r *ToolRegistry) AuthorizeDecision(
	dec ModelDecision,
	env EnvelopeSnapshot,
	elemMeta map[string]ElementContext,
) (derivedMutating bool, risk EndpointRisk, err error) {
	if _, ok := r.Lookup(dec.Action); !ok {
		return true, RiskUnknown, fmt.Errorf("%w: %q", ErrToolNotAllowed, dec.Action)
	}
	if dec.Action == "stop" {
		return false, RiskSafeReadOnly, nil
	}

	method := strings.ToUpper(strings.TrimSpace(dec.Method))
	switch dec.Action {
	case "expand_ui", "assert", "capture_state":
		return false, RiskSafeReadOnly, nil

	case "fill", "select":
		derivedMutating = true
		risk = RiskUnknown

	case "press":
		key, _ := dec.Value.(string)
		el := elemMeta[strings.TrimSpace(dec.Target)]
		if !IsSafeNavigationKey(key) || (el.InsideForm && strings.EqualFold(key, "Enter")) {
			derivedMutating = true
			risk = RiskUnknown
		} else {
			derivedMutating = false
			risk = RiskSafeReadOnly
		}

	case "goto":
		targetURL := strings.TrimSpace(dec.TargetURL)
		if targetURL == "" {
			targetURL = strings.TrimSpace(dec.Target)
		}
		if targetURL == "" {
			return true, RiskUnknown, fmt.Errorf("%w: goto requires target_url", ErrInvalidModelDecision)
		}
		risk = ClassifyURLRisk(targetURL, env.ExcludePaths)
		if err := validateURLInEnvelope(targetURL, env); err != nil {
			return true, risk, err
		}
		if method == "" {
			method = "GET"
		}
		if method != "GET" && method != "HEAD" && method != "OPTIONS" {
			derivedMutating = true
		} else if risk != RiskSafeReadOnly {
			derivedMutating = true
		}

	case "click":
		el := elemMeta[strings.TrimSpace(dec.Target)]
		checkURL := strings.TrimSpace(dec.TargetURL)
		if checkURL == "" {
			checkURL = strings.TrimSpace(el.Href)
		}
		if checkURL == "" {
			checkURL = strings.TrimSpace(el.FormAction)
		}
		if checkURL != "" {
			uRisk := ClassifyURLRisk(checkURL, env.ExcludePaths)
			if err := validateURLInEnvelope(checkURL, env); err != nil {
				return true, uRisk, err
			}
			if uRisk != RiskSafeReadOnly {
				derivedMutating = true
				risk = uRisk
				break
			}
		}
		combined := strings.TrimSpace(el.AccessibleName + " " + el.TextContent + " " + dec.Target)
		if destructiveLabelRe.MatchString(combined) {
			derivedMutating = true
			risk = RiskDestructive
			break
		}
		it := strings.ToLower(strings.TrimSpace(el.InputType))
		if it == "submit" || it == "reset" || el.InsideForm {
			derivedMutating = true
			risk = RiskUnknown
			break
		}
		vr := strings.ToLower(strings.TrimSpace(el.VerifiedRisk))
		if vr == "read_only" || vr == "safe_ui_expand" {
			derivedMutating = false
			risk = RiskSafeReadOnly
		} else {
			derivedMutating = true
			risk = RiskUnknown
		}

	case "authenticate":
		acct := strings.TrimSpace(dec.AccountID)
		if acct == "" {
			return false, RiskUnknown, fmt.Errorf("%w: account_id is required", ErrInvalidAccount)
		}
		if !ValidateSymbolicValueRef(dec.ValueRef) {
			return false, RiskUnknown, fmt.Errorf("%w: symbolic value_ref (vault:// or secret://) is required", ErrPlaintextCredential)
		}
		if dec.Value != nil {
			return false, RiskUnknown, ErrPlaintextCredential
		}
		allowed := false
		for _, a := range env.AuthorizedAccountIDs {
			if strings.EqualFold(strings.TrimSpace(a), acct) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false, RiskDeniedPolicy, fmt.Errorf("%w: account_id %q not authorized", ErrInvalidAccount, acct)
		}
		return false, RiskSafeReadOnly, nil
	}

	if method != "" && len(env.AllowedMethods) > 0 {
		ok := false
		for _, m := range env.AllowedMethods {
			if strings.EqualFold(strings.TrimSpace(m), method) {
				ok = true
				break
			}
		}
		if !ok {
			return derivedMutating, risk, fmt.Errorf("%w: method %q outside allowed_methods", ErrEnvelopeDenied, method)
		}
	}

	if env.MutationPolicy == "read_only" && (derivedMutating || risk != RiskSafeReadOnly) {
		return derivedMutating, risk, fmt.Errorf("%w: action %q (risk=%s) blocked under read_only", ErrMutationForbidden, dec.Action, risk)
	}
	return derivedMutating, risk, nil
}

func validateURLInEnvelope(rawURL string, env EnvelopeSnapshot) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%w: invalid target URL %q", ErrEnvelopeDenied, rawURL)
	}
	hostPort := strings.ToLower(u.Host)
	hostName := strings.ToLower(u.Hostname())
	hostOK := false
	for _, h := range env.AllowedHosts {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh == hostPort || (u.Port() == "" && lh == hostName) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return fmt.Errorf("%w: host %q outside allowed_hosts", ErrEnvelopeDenied, u.Host)
	}
	pathname := u.EscapedPath()
	if pathname == "" {
		pathname = "/"
	}
	if matchesPath(pathname, env.ExcludePaths) {
		return fmt.Errorf("%w: path %q blocked by exclude_paths", ErrEnvelopeDenied, pathname)
	}
	if len(env.IncludePaths) > 0 && !matchesPath(pathname, env.IncludePaths) {
		return fmt.Errorf("%w: path %q outside include_paths", ErrEnvelopeDenied, pathname)
	}
	return nil
}
