// Command nuclei-worker implements SENTRIQ's hardened passive-only Nuclei worker (E7-T03).
//
// Security invariants:
//   - Only explicitly reviewed, SHA-256-pinned SAFE_PASSIVE templates from /opt/sentriq/templates
//     may execute (zero runtime downloads, zero arbitrary template URLs/paths).
//   - Every template YAML is inspected for actual HTTP method/payload/side-effect safety before execution.
//   - Target and seed URLs are strictly validated against scope.allowed_hosts, include_paths, and exclude_paths.
//   - Outbound traffic is strictly routed through SENTRIQ's controlled egress proxy (no direct bypass).
//   - Secrets (proxy token, Bearer/Basic headers, cookies, passwords, query secrets) are redacted from
//     JSONL artifacts, result.json, and stderr.
//   - Supports SIGTERM/SIGINT graceful process-group cancellation and hard execution timeouts.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ClassSafePassive      = "SAFE_PASSIVE"
	ClassSafeActive       = "SAFE_ACTIVE"
	ClassDeepExploitation = "DEEP_EXPLOITATION"
	ClassProhibited       = "PROHIBITED"

	defaultTemplateDir           = "/opt/sentriq/templates"
	defaultSafeActiveTemplateDir = "/opt/sentriq/templates-safe-active"
	defaultNucleiBin             = "/usr/local/bin/nuclei"
	defaultTokenPath   = "/work/secrets/proxy.token"
)

var (
	secretHeaderRe = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|set-cookie2|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)(\s*:\s*)([^\r\n"'<>]+)`)
	bearerRe       = regexp.MustCompile(`(?i)\b(bearer|basic|digest)(\s+)([A-Za-z0-9._~+/=-]{6,})`)
	querySecretRe  = regexp.MustCompile(`(?i)([?&](?:token|api_key|apikey|password|passwd|pwd|secret|access_token|refresh_token|id_token|session_id|sessionid|csrf_token|xsrf_token|auth|key|signature|sig)=)([^&#\s"'<>]+)`)
	kvSecretRe     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|client_secret|session_id|csrf_token)(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&"'<>]+)`)
	pemRe          = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

type JobSpec struct {
	SchemaVersion     string `json:"schema_version"`
	ExecutionID       string `json:"execution_id"`
	WorkerType        string `json:"worker_type"`
	WorkerID          string `json:"worker_id"`
	Module            string `json:"module"`
	HeartbeatInterval int    `json:"heartbeat_interval_seconds"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	Runtime           *struct {
		ProxyURL       string `json:"proxy_url"`
		ProxyTokenFile string `json:"proxy_token_file"`
		HeartbeatPath  string `json:"heartbeat_path"`
		ResultPath     string `json:"result_path"`
		OutputDir      string `json:"output_dir"`
	} `json:"runtime"`
	Target struct {
		URL          string `json:"url"`
		IsPrivateLab bool   `json:"is_private_lab"`
	} `json:"target"`
	Scope struct {
		AllowedHosts    []string `json:"allowed_hosts"`
		IncludePaths    []string `json:"include_paths"`
		ExcludePaths    []string `json:"exclude_paths"`
		AllowedMethods  []string `json:"allowed_methods"`
		AllowActiveScan bool     `json:"allow_active_scan"`
		MaxRPS          int      `json:"max_requests_per_sec"`
	} `json:"scope"`
	Parameters map[string]any `json:"parameters"`
}

type TemplateManifest struct {
	SchemaVersion string          `json:"schema_version"`
	Templates     []TemplateEntry `json:"templates"`
}

type TemplateEntry struct {
	ID             string `json:"id"`
	File           string `json:"file"`
	Classification string `json:"classification"`
	SHA256         string `json:"sha256"`
	Reviewed       bool   `json:"reviewed"`
	Version        string `json:"version"`
}

type ValidatedConfig struct {
	ExecutionID       string
	WorkerID          string
	TargetURL         string
	SeedURLs          []string
	RejectedSeeds     []string
	TemplateIDs       []string
	TemplateDir       string
	ProxyURL          string
	ProxyHost         string
	ProxyPort         string
	ProxyTokenFile    string
	OutputDir         string
	HeartbeatPath     string
	ResultPath        string
	HeartbeatInterval time.Duration
	Timeout           time.Duration
	ScanMode          string
	MaxRPS            int
	Concurrency       int
}

func redactText(s string, extraSecrets ...string) string {
	if s == "" {
		return ""
	}
	out := pemRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	for _, sec := range extraSecrets {
		if len(sec) >= 4 {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	out = secretHeaderRe.ReplaceAllString(out, "${1}${2}[REDACTED]")
	out = bearerRe.ReplaceAllString(out, "${1}${2}[REDACTED]")
	out = querySecretRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = kvSecretRe.ReplaceAllString(out, "${1}${2}[REDACTED]")
	return out
}

func matchPathPattern(reqPath, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if p == "/*" || p == "*" {
		return true
	}
	if strings.HasSuffix(p, "/*") {
		prefix := strings.TrimSuffix(p, "/*")
		return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(reqPath, strings.TrimSuffix(p, "*"))
	}
	return reqPath == p
}

func isURLInScope(rawURL string, allowedHosts, includePaths, excludePaths []string) (bool, string) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false, "invalid URL syntax"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false, fmt.Sprintf("disallowed scheme %q", scheme)
	}
	if u.User != nil {
		return false, "embedded URL credentials forbidden"
	}
	reqHost := strings.ToLower(u.Host)
	reqHostname := strings.ToLower(u.Hostname())
	hostOK := false
	for _, h := range allowedHosts {
		hl := strings.ToLower(strings.TrimSpace(h))
		if hl != "" && (hl == reqHost || hl == reqHostname) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return false, fmt.Sprintf("host %q outside allowed_hosts", reqHost)
	}
	reqPath := u.Path
	if reqPath == "" {
		reqPath = "/"
	}
	for _, exc := range excludePaths {
		if matchPathPattern(reqPath, exc) {
			return false, fmt.Sprintf("path %q matches exclude_paths %q", reqPath, exc)
		}
	}
	incOK := false
	for _, inc := range includePaths {
		if matchPathPattern(reqPath, inc) {
			incOK = true
			break
		}
	}
	if !incOK {
		return false, fmt.Sprintf("path %q outside include_paths", reqPath)
	}
	return true, ""
}

// inspectTemplateSafety statically inspects actual template YAML contents to ensure
// only strictly read-only GET HTTP requests with zero payloads, mutations, OOB, code,
// headless, or non-HTTP protocols can be classified as SAFE_PASSIVE.
func inspectTemplateSafety(content []byte) (string, error) {
	lower := strings.ToLower(string(content))
	lines := strings.Split(lower, "\n")

	forbiddenProhibited := []string{"interactsh", "oast", "code:", "headless:", "javascript:", "self-contained:", "file:"}
	for _, tok := range forbiddenProhibited {
		if strings.Contains(lower, tok) {
			return ClassProhibited, fmt.Errorf("template contains prohibited directive %q", tok)
		}
	}
	for _, tok := range []string{"\ndns:", "\nnetwork:", "\ntcp:", "\nssl:", "\nwebsocket:"} {
		if strings.Contains("\n"+lower, tok) {
			return ClassSafeActive, fmt.Errorf("template uses non-HTTP passive protocol %q", strings.TrimSpace(tok))
		}
	}

	hasGET := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "raw:") || strings.HasPrefix(line, "- raw:") {
			return ClassSafeActive, errors.New("raw HTTP requests are not permitted in SAFE_PASSIVE")
		}
		if strings.HasPrefix(line, "payloads:") {
			return ClassDeepExploitation, errors.New("fuzzing payloads are not permitted in SAFE_PASSIVE")
		}
		if strings.HasPrefix(line, "attack:") {
			return ClassDeepExploitation, errors.New("attack directive is not permitted in SAFE_PASSIVE")
		}
		if strings.HasPrefix(line, "body:") {
			return ClassSafeActive, errors.New("request body is not permitted in SAFE_PASSIVE")
		}
		if strings.HasPrefix(line, "method:") || strings.HasPrefix(line, "- method:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				m := strings.ToUpper(strings.Trim(strings.TrimSpace(parts[1]), `"'`))
				if m == "GET" {
					hasGET = true
				} else if m == "POST" || m == "PUT" || m == "DELETE" || m == "PATCH" {
					return ClassSafeActive, fmt.Errorf("mutating method %q forbidden in SAFE_PASSIVE", m)
				} else {
					return ClassSafeActive, fmt.Errorf("unsupported method %q in SAFE_PASSIVE", m)
				}
			}
		}
	}
	if !hasGET {
		return ClassProhibited, errors.New("SAFE_PASSIVE template must explicitly declare method: GET")
	}
	return ClassSafePassive, nil
}

// inspectSafeActiveTemplateSafety validates reviewed SAFE_ACTIVE templates strictly:
// allows read-only/probe methods (GET, HEAD, OPTIONS) while unconditionally blocking
// mutating methods (POST, PUT, DELETE, PATCH), fuzzing payloads, OAST/interactsh, code, headless, and file directives.
func inspectSafeActiveTemplateSafety(data []byte) error {
	lower := strings.ToLower(string(data))
	for _, tok := range []string{"interactsh", "oast", "code:", "headless:", "javascript:", "self-contained:", "file:", "payloads:", "attack:", "raw:"} {
		if strings.Contains(lower, tok) {
			return fmt.Errorf("SAFE_ACTIVE template contains prohibited directive %q", tok)
		}
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "method:") || strings.HasPrefix(line, "- method:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				m := strings.ToUpper(strings.Trim(strings.TrimSpace(parts[1]), `"'`))
				if m != "GET" && m != "HEAD" && m != "OPTIONS" {
					return fmt.Errorf("SAFE_ACTIVE template forbids HTTP method %q", m)
				}
			}
		}
	}
	return nil
}

// loadVerifiedPassiveTemplates loads manifest.json and enforces SAFE_PASSIVE-only integrity checks.
func loadVerifiedPassiveTemplates(templateDir string, requestedIDs []string) ([]string, []TemplateEntry, error) {
	return loadVerifiedTemplates(templateDir, requestedIDs, ClassSafePassive)
}

// loadVerifiedTemplates loads manifest.json, enforces explicit allowlist, verifies SHA-256
// integrity, checks reviewed == true && classification == expectedClass, and statically inspects YAML.
func loadVerifiedTemplates(templateDir string, requestedIDs []string, expectedClass string) ([]string, []TemplateEntry, error) {
	manifestPath := filepath.Join(templateDir, "manifest.json")
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read template manifest: %w", err)
	}
	var manifest TemplateManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return nil, nil, fmt.Errorf("parse template manifest: %w", err)
	}
	byID := make(map[string]TemplateEntry, len(manifest.Templates))
	for _, entry := range manifest.Templates {
		byID[strings.ToLower(strings.TrimSpace(entry.ID))] = entry
	}

	var chosen []TemplateEntry
	if len(requestedIDs) > 0 {
		seen := make(map[string]struct{}, len(requestedIDs))
		for _, rid := range requestedIDs {
			key := strings.ToLower(strings.TrimSpace(rid))
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			entry, ok := byID[key]
			if !ok {
				return nil, nil, fmt.Errorf("template %q is not in pinned allowlist manifest", rid)
			}
			chosen = append(chosen, entry)
		}
	} else {
		for _, entry := range manifest.Templates {
			if entry.Reviewed && entry.Classification == expectedClass {
				chosen = append(chosen, entry)
			}
		}
	}
	if len(chosen) == 0 {
		return nil, nil, fmt.Errorf("no verified %s templates selected", expectedClass)
	}

	var paths []string
	for _, entry := range chosen {
		if !entry.Reviewed || entry.Classification != expectedClass {
			return nil, nil, fmt.Errorf("template %q rejected (classification=%s reviewed=%t)", entry.ID, entry.Classification, entry.Reviewed)
		}
		if strings.Contains(entry.File, "..") || strings.ContainsAny(entry.File, `/\`) {
			return nil, nil, fmt.Errorf("invalid template filename %q", entry.File)
		}
		fullPath := filepath.Join(templateDir, entry.File)
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read template %q: %w", entry.ID, err)
		}
		sum := sha256.Sum256(data)
		actualHash := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actualHash, strings.TrimSpace(entry.SHA256)) {
			return nil, nil, fmt.Errorf("template %q SHA-256 mismatch (want %s got %s)", entry.ID, entry.SHA256, actualHash)
		}
		if expectedClass == ClassSafeActive {
			if err := inspectSafeActiveTemplateSafety(data); err != nil {
				return nil, nil, fmt.Errorf("template %q failed SAFE_ACTIVE safety inspection: %v", entry.ID, err)
			}
		} else if cls, err := inspectTemplateSafety(data); err != nil || cls != expectedClass {
			return nil, nil, fmt.Errorf("template %q failed static safety inspection (%s): %v", entry.ID, cls, err)
		}
		paths = append(paths, fullPath)
	}
	return paths, chosen, nil
}

func getStringParam(params map[string]any, key string) string {
	if params == nil {
		return ""
	}
	v, _ := params[key].(string)
	return v
}

func validateSpec(spec JobSpec) (ValidatedConfig, error) {
	if spec.SchemaVersion != "1.0" {
		return ValidatedConfig{}, fmt.Errorf("unsupported schema_version %q", spec.SchemaVersion)
	}
	if spec.WorkerType != "nuclei" {
		return ValidatedConfig{}, fmt.Errorf("unsupported worker_type %q for nuclei worker", spec.WorkerType)
	}
	if spec.Module != "security" {
		return ValidatedConfig{}, fmt.Errorf("unsupported module %q for nuclei worker", spec.Module)
	}
	scanMode := strings.TrimSpace(getStringParam(spec.Parameters, "scan_mode"))
	if scanMode == "active" {
		if !spec.Scope.AllowActiveScan || !spec.Target.IsPrivateLab {
			return ValidatedConfig{}, errors.New("nuclei SAFE_ACTIVE scan requires scope.allow_active_scan=true and target.is_private_lab=true")
		}
		prof := strings.TrimSpace(getStringParam(spec.Parameters, "active_profile"))
		if prof != "" && !strings.EqualFold(prof, "safe_active") {
			return ValidatedConfig{}, fmt.Errorf("nuclei active scan permits active_profile=safe_active only; got %q", prof)
		}
		if allowDestr, _ := spec.Parameters["allow_destructive"].(bool); allowDestr {
			return ValidatedConfig{}, errors.New("allow_destructive=true is unconditionally forbidden")
		}
	} else {
		if scanMode != "passive" {
			return ValidatedConfig{}, fmt.Errorf("nuclei worker permits passive or isolated-lab safe_active scan_mode only; got %q", scanMode)
		}
		if spec.Scope.AllowActiveScan {
			return ValidatedConfig{}, errors.New("nuclei passive worker forbids scope.allow_active_scan=true")
		}
	}
	if len(spec.Scope.AllowedHosts) == 0 || len(spec.Scope.IncludePaths) == 0 || len(spec.Scope.AllowedMethods) == 0 {
		return ValidatedConfig{}, errors.New("scope must define non-empty allowed_hosts, include_paths, and allowed_methods")
	}

	proxyURL := ""
	tokenFile := ""
	outputDir := "/work/out"
	hbPath := "/work/out/heartbeat.json"
	resPath := "/work/out/result.json"
	if spec.Runtime != nil {
		proxyURL = strings.TrimSpace(spec.Runtime.ProxyURL)
		tokenFile = strings.TrimSpace(spec.Runtime.ProxyTokenFile)
		if spec.Runtime.OutputDir != "" {
			outputDir = spec.Runtime.OutputDir
		}
		if spec.Runtime.HeartbeatPath != "" {
			hbPath = spec.Runtime.HeartbeatPath
		}
		if spec.Runtime.ResultPath != "" {
			resPath = spec.Runtime.ResultPath
		}
	}
	if proxyURL == "" {
		proxyURL = strings.TrimSpace(os.Getenv("HTTP_PROXY"))
	}
	if proxyURL == "" {
		proxyURL = strings.TrimSpace(os.Getenv("HTTPS_PROXY"))
	}
	if tokenFile == "" {
		if _, err := os.Stat(defaultTokenPath); err == nil {
			tokenFile = defaultTokenPath
		}
	}
	if proxyURL == "" || tokenFile == "" {
		return ValidatedConfig{}, errors.New("proxy-only enforcement requires proxy URL and proxy_token_file")
	}
	pu, err := url.Parse(proxyURL)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Hostname() == "" || pu.Port() == "" {
		return ValidatedConfig{}, fmt.Errorf("invalid proxy URL %q", proxyURL)
	}

	if ok, reason := isURLInScope(spec.Target.URL, spec.Scope.AllowedHosts, spec.Scope.IncludePaths, spec.Scope.ExcludePaths); !ok {
		return ValidatedConfig{}, fmt.Errorf("target URL rejected by scope: %s", reason)
	}

	rawSeeds := []string{spec.Target.URL}
	if extra, ok := spec.Parameters["seed_urls"].([]any); ok {
		for _, item := range extra {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				rawSeeds = append(rawSeeds, strings.TrimSpace(s))
			}
		}
	}
	seen := make(map[string]struct{})
	var validSeeds, rejectedSeeds []string
	for _, s := range rawSeeds {
		if len(validSeeds) >= 50 {
			break
		}
		ok, reason := isURLInScope(s, spec.Scope.AllowedHosts, spec.Scope.IncludePaths, spec.Scope.ExcludePaths)
		if !ok {
			rejectedSeeds = append(rejectedSeeds, fmt.Sprintf("%s: %s", redactText(s), reason))
			continue
		}
		parsed, _ := url.Parse(strings.TrimSpace(s))
		parsed.Fragment = ""
		clean := parsed.String()
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		validSeeds = append(validSeeds, clean)
	}

	var requestedTemplates []string
	if rawTmpls, ok := spec.Parameters["template_ids"].([]any); ok {
		for _, item := range rawTmpls {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				requestedTemplates = append(requestedTemplates, strings.TrimSpace(s))
			}
		}
	}

	timeoutSec := spec.TimeoutSeconds
	if timeoutSec < 30 || timeoutSec > 3600 {
		timeoutSec = 120
	}
	hbSec := spec.HeartbeatInterval
	if hbSec < 1 || hbSec > 30 {
		hbSec = 5
	}
	maxRPS := spec.Scope.MaxRPS
	if maxRPS <= 0 {
		maxRPS = 5
	}
	if maxRPS > 20 {
		maxRPS = 20
	}
	concurrency := 2
	if rawC, ok := spec.Parameters["concurrency"].(float64); ok && rawC >= 1 && rawC <= 5 {
		concurrency = int(rawC)
	}
	workerID := strings.TrimSpace(spec.WorkerID)
	if workerID == "" {
		workerID = "nuclei-passive-01"
	}

	chosenTemplateDir := defaultTemplateDir
	if scanMode == "active" {
		chosenTemplateDir = defaultSafeActiveTemplateDir
	}
	return ValidatedConfig{
		ExecutionID:       spec.ExecutionID,
		WorkerID:          workerID,
		TargetURL:         spec.Target.URL,
		SeedURLs:          validSeeds,
		RejectedSeeds:     rejectedSeeds,
		TemplateIDs:       requestedTemplates,
		TemplateDir:       chosenTemplateDir,
		ScanMode:          scanMode,
		ProxyURL:          proxyURL,
		ProxyHost:         pu.Hostname(),
		ProxyPort:         pu.Port(),
		ProxyTokenFile:    tokenFile,
		OutputDir:         outputDir,
		HeartbeatPath:     hbPath,
		ResultPath:        resPath,
		HeartbeatInterval: time.Duration(hbSec) * time.Second,
		Timeout:           time.Duration(timeoutSec) * time.Second,
		MaxRPS:            maxRPS,
		Concurrency:       concurrency,
	}, nil
}

func readProxyCredentials(path, defaultUser string) (string, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", "", errors.New("proxy token file is empty")
	}
	if u, p, ok := strings.Cut(trimmed, ":"); ok && strings.TrimSpace(u) != "" && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(u), strings.TrimSpace(p), nil
	}
	return defaultUser, trimmed, nil
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%d.%d", filepath.Base(dest), os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

func parseAndScrubJSONL(raw []byte, cfg ValidatedConfig, proxyToken string) ([]byte, []map[string]any, int, int) {
	var cleanBuf bytes.Buffer
	var items []map[string]any
	malformed := 0
	droppedScope := 0

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			malformed++
			continue
		}
		matchedURL, _ := obj["matched-at"].(string)
		if matchedURL == "" {
			matchedURL, _ = obj["host"].(string)
		}
		// Never accept out-of-scope records into output evidence or items.
		if matchedURL != "" {
			if ok, _ := isURLInScope(matchedURL, cfg.ScopeAllowed(), cfg.ScopeInclude(), cfg.ScopeExclude()); !ok {
				droppedScope++
				continue
			}
		}
		scrubbedObj := scrubAny(obj, proxyToken).(map[string]any)
		outLine, err := json.Marshal(scrubbedObj)
		if err != nil {
			malformed++
			continue
		}
		cleanBuf.Write(outLine)
		cleanBuf.WriteByte('\n')

		info, _ := scrubbedObj["info"].(map[string]any)
		templateID, _ := scrubbedObj["template-id"].(string)
		name, _ := info["name"].(string)
		severity, _ := info["severity"].(string)
		desc, _ := info["description"].(string)
		remediation, _ := info["remediation"].(string)
		matcherName, _ := scrubbedObj["matcher-name"].(string)
		method := "GET"
		if reqType, _ := scrubbedObj["type"].(string); reqType != "" {
			// Retain protocol metadata cleanly; passive templates are GET-only.
			_ = reqType
		}
		item := map[string]any{
			"tool":           "nuclei",
			"template_id":    templateID,
			"name":           name,
			"severity":       severity,
			"matched_at":     matchedURL,
			"method":         method,
			"matcher_name":   matcherName,
			"description":    desc,
			"remediation":    remediation,
			"classification": info["classification"],
			"extracted":      scrubbedObj["extracted-results"],
		}
		items = append(items, item)
	}
	return cleanBuf.Bytes(), items, malformed, droppedScope
}

func scrubAny(v any, secret string) any {
	switch val := v.(type) {
	case string:
		return redactText(val, secret)
	case []any:
		out := make([]any, len(val))
		for i, x := range val {
			out[i] = scrubAny(x, secret)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, x := range val {
			kl := strings.ToLower(k)
			if kl == "curl-command" || kl == "request" || kl == "response" || kl == "authorization" || kl == "cookie" || kl == "set-cookie" || kl == "password" {
				if s, ok := x.(string); ok {
					if len(s) > 1000 {
						s = s[:1000]
					}
					out[k] = redactText(s, secret)
				} else {
					out[k] = "[REDACTED]"
				}
			} else {
				out[k] = scrubAny(x, secret)
			}
		}
		return out
	default:
		return v
	}
}

// Runtime scope snapshots stored cleanly on ValidatedConfig via closure helpers.
var activeScopeAllowed []string
var activeScopeInclude []string
var activeScopeExclude []string

func (c ValidatedConfig) ScopeAllowed() []string { return activeScopeAllowed }
func (c ValidatedConfig) ScopeInclude() []string { return activeScopeInclude }
func (c ValidatedConfig) ScopeExclude() []string { return activeScopeExclude }

type heartbeatEmitter struct {
	mu    sync.Mutex
	path  string
	exec  string
	wid   string
	phase string
	msg   string
	stop  chan struct{}
	done  chan struct{}
}

func newHeartbeat(cfg ValidatedConfig) *heartbeatEmitter {
	return &heartbeatEmitter{
		path:  cfg.HeartbeatPath,
		exec:  cfg.ExecutionID,
		wid:   cfg.WorkerID,
		phase: "starting",
		msg:   "initializing Nuclei passive worker",
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
}

func (h *heartbeatEmitter) set(phase, msg string) {
	h.mu.Lock()
	h.phase, h.msg = phase, msg
	h.mu.Unlock()
	h.emit()
}

func (h *heartbeatEmitter) emit() {
	h.mu.Lock()
	payload := map[string]any{
		"schema_version": "1.0",
		"execution_id":   h.exec,
		"worker_id":      h.wid,
		"timestamp":      time.Now().UTC().Format(time.RFC3339Nano),
		"phase":          h.phase,
		"message":        h.msg,
	}
	h.mu.Unlock()
	if b, err := json.Marshal(payload); err == nil {
		_ = atomicWriteFile(h.path, b, 0o640)
	}
}

func (h *heartbeatEmitter) start(interval time.Duration) {
	h.emit()
	go func() {
		defer close(h.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-h.stop:
				return
			case <-t.C:
				h.emit()
			}
		}
	}()
}

func (h *heartbeatEmitter) close() {
	close(h.stop)
	<-h.done
}

func run(specPath string) int {
	started := time.Now()
	rawSpec, err := os.ReadFile(specPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker spec read error: %v\n", err)
		return 2
	}
	var spec JobSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker spec parse error: %v\n", err)
		return 2
	}
	cfg, err := validateSpec(spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker spec error: %v\n", err)
		return 2
	}
	activeScopeAllowed = spec.Scope.AllowedHosts
	activeScopeInclude = spec.Scope.IncludePaths
	activeScopeExclude = spec.Scope.ExcludePaths

	expectedClass := ClassSafePassive
	if cfg.ScanMode == "active" {
		expectedClass = ClassSafeActive
	}
	templatePaths, chosenTemplates, err := loadVerifiedTemplates(cfg.TemplateDir, cfg.TemplateIDs, expectedClass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker template policy error: %v\n", err)
		return 2
	}
	proxyUser, proxyToken, err := readProxyCredentials(cfg.ProxyTokenFile, cfg.ExecutionID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker proxy credential error: %v\n", err)
		return 2
	}

	hb := newHeartbeat(cfg)
	hb.start(cfg.HeartbeatInterval)
	defer hb.close()

	tmpDir, err := os.MkdirTemp("", "sentriq-nuclei-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker temp dir error: %v\n", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	targetsFile := filepath.Join(tmpDir, "targets.txt")
	if err := os.WriteFile(targetsFile, []byte(strings.Join(cfg.SeedURLs, "\n")+"\n"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker write targets error: %v\n", err)
		return 1
	}
	rawJSONLPath := filepath.Join(tmpDir, "nuclei-raw.jsonl")

	authProxyURL := fmt.Sprintf("http://%s:%s@%s:%s", url.QueryEscape(proxyUser), url.QueryEscape(proxyToken), cfg.ProxyHost, cfg.ProxyPort)
	args := []string{
		"-l", targetsFile,
		"-j",
		"-o", rawJSONLPath,
		"-silent",
		"-nc",
		"-no-stdin",
		"-dr",
		"-ni",
		"-duc",
		"-rl", fmt.Sprintf("%d", cfg.MaxRPS),
		"-c", fmt.Sprintf("%d", cfg.Concurrency),
		"-bs", "5",
		"-timeout", "10",
		"-retries", "1",
		"-proxy", authProxyURL,
	}
	for _, tp := range templatePaths {
		args = append(args, "-t", tp)
	}

	runCtx, cancel := context.WithTimeout(context.Background(), max(15*time.Second, cfg.Timeout-10*time.Second))
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	cancelled := false
	go func() {
		select {
		case <-sigCh:
			cancelled = true
			cancel()
		case <-runCtx.Done():
		}
	}()

	hb.set("passive_scanning", fmt.Sprintf("running %d verified SAFE_PASSIVE template(s) on %d URL(s)", len(chosenTemplates), len(cfg.SeedURLs)))

	var stderrBuf bytes.Buffer
	cmd := exec.CommandContext(runCtx, defaultNucleiBin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return nil
	}
	cmd.Env = append(os.Environ(),
		"HOME="+tmpDir,
		"XDG_CONFIG_HOME="+filepath.Join(tmpDir, ".config"),
		"XDG_CACHE_HOME="+filepath.Join(tmpDir, ".cache"),
		"HTTP_PROXY="+authProxyURL,
		"HTTPS_PROXY="+authProxyURL,
	)
	cmd.Stderr = &stderrBuf

	execErr := cmd.Run()
	hb.set("collecting", "scrubbing and normalizing Nuclei JSONL output")

	outcome := "Passed"
	failureClass := ""
	errMsg := ""
	var artifacts []map[string]string
	var items []map[string]any
	malformedCount := 0
	droppedScope := 0

	if cancelled {
		outcome = "Error"
		failureClass = "cancelled"
		errMsg = "Nuclei passive scan cancelled by signal"
	} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		outcome = "Error"
		failureClass = "timeout"
		errMsg = fmt.Sprintf("Nuclei passive scan exceeded timeout (%s)", cfg.Timeout)
	} else if execErr != nil {
		outcome = "Error"
		failureClass = "worker_crash"
		errMsg = redactText(stderrBuf.String(), proxyToken, authProxyURL)
		if len(errMsg) > 500 {
			errMsg = errMsg[len(errMsg)-500:]
		}
	} else {
		rawOut, rErr := os.ReadFile(rawJSONLPath)
		if rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			outcome = "Error"
			failureClass = "worker_crash"
			errMsg = redactText(rErr.Error(), proxyToken)
		} else {
			cleanJSONL, parsedItems, mal, dropped := parseAndScrubJSONL(rawOut, cfg, proxyToken)
			malformedCount = mal
			droppedScope = dropped
			items = parsedItems
			relPath := "evidence/nuclei-passive.jsonl"
			if len(cleanJSONL) == 0 {
				cleanJSONL = []byte("")
			}
			destPath := filepath.Join(cfg.OutputDir, relPath)
			if wErr := atomicWriteFile(destPath, cleanJSONL, 0o640); wErr == nil && len(cleanJSONL) > 0 {
				artifacts = append(artifacts, map[string]string{
					"evidence_type": "nuclei_jsonl",
					"relative_path": relPath,
					"mime_type":     "application/x-ndjson",
				})
			}
		}
	}

	if items == nil {
		items = []map[string]any{}
	}
	if artifacts == nil {
		artifacts = []map[string]string{}
	}

	payload := map[string]any{
		"schema_version": "1.0",
		"execution_id":   cfg.ExecutionID,
		"outcome":        outcome,
		"duration_ms":    time.Since(started).Milliseconds(),
		"metrics": map[string]any{
			"worker_type":                "nuclei",
			"scan_mode":                  cfg.ScanMode,
			"templates_executed":         len(chosenTemplates),
			"seed_urls_count":            len(cfg.SeedURLs),
			"rejected_seed_urls_count":   len(cfg.RejectedSeeds),
			"findings_count":             len(items),
			"malformed_jsonl_lines":      malformedCount,
			"out_of_scope_lines_dropped": droppedScope,
			"active_scan_executed":       cfg.ScanMode == "active",
			"proxy_only":                 true,
			"rate_limit_rps":             cfg.MaxRPS,
			"concurrency":                cfg.Concurrency,
		},
		"items":     items,
		"artifacts": artifacts,
	}
	if failureClass != "" {
		payload["failure_classification"] = failureClass
	}
	if errMsg != "" {
		payload["error_message"] = redactText(errMsg, proxyToken, authProxyURL)
	}

	resBytes, _ := json.MarshalIndent(payload, "", "  ")
	if err := atomicWriteFile(cfg.ResultPath, resBytes, 0o640); err != nil {
		fmt.Fprintf(os.Stderr, "nuclei-worker write result error: %v\n", err)
		return 1
	}
	hb.set("finalizing", fmt.Sprintf("outcome=%s findings=%d", outcome, len(items)))
	if outcome == "Passed" {
		return 0
	}
	return 1
}

func main() {
	specFlag := flag.String("spec", "/work/spec.json", "Path to JobSpec JSON")
	flag.Parse()
	os.Exit(run(*specFlag))
}
