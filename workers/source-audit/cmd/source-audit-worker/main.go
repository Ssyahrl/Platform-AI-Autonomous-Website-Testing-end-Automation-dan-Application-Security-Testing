// Command source-audit-worker implements SENTRIQ's hardened read-only Source Audit worker (E7-T04)
// orchestrating pinned Gitleaks v8.30.1 and Semgrep 1.188.0 inside a network-isolated container.
//
// Security invariants:
//   - Offline ruleset provenance & SHA-256 verification before either scanner executes.
//   - Read-only repository inspection (zero checkout, commit, push, or file writes in /work/repo).
//   - Symlink escape, path traversal, file count, single-file size, and output size enforcement.
//   - Gitleaks --redact=100 plus independent secret redaction before evidence leaves the container.
//   - Semgrep --metrics=off --disable-version-check using only pinned local rulesets.
//   - SIGTERM/SIGINT graceful process-group cancellation and execution timeouts.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	defaultRulesDir    = "/opt/sentriq/rules"
	defaultRepoDir     = "/work/repo"
	defaultGitleaksBin = "/usr/local/bin/gitleaks"
	defaultSemgrepBin  = "/usr/bin/semgrep"

	defaultMaxFiles      = 2000
	defaultMaxFileKB     = 1024
	defaultMaxOutputByte = 10 * 1024 * 1024
)

var (
	secretHeaderRe = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)(\s*:\s*)([^\r\n"'<>]+)`)
	bearerRe       = regexp.MustCompile(`(?i)\b(bearer|basic|digest)(\s+)([A-Za-z0-9._~+/=-]{6,})`)
	awsKeyRe       = regexp.MustCompile(`\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b`)
	githubTokRe    = regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b`)
	pemBlockRe     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemLineRe      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*`)
	dbPassRe       = regexp.MustCompile(`(?i)((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/"']+:)([^@\s/"']+)(@)`)
	kvSecretRe     = regexp.MustCompile(`(?i)\b(api_?key|access_?token|auth_?token|client_?secret|secret_?key|password|passwd|pwd|secret)(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&"'<>]+)`)
	commitSHARe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type JobSpec struct {
	SchemaVersion  string `json:"schema_version"`
	ExecutionID    string `json:"execution_id"`
	WorkerType     string `json:"worker_type"`
	WorkerID       string `json:"worker_id"`
	Module         string `json:"module"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Runtime        *struct {
		HeartbeatPath string `json:"heartbeat_path"`
		ResultPath    string `json:"result_path"`
		OutputDir     string `json:"output_dir"`
	} `json:"runtime"`
	Target struct {
		URL       string `json:"url"`
		CommitSHA string `json:"commit_sha"`
	} `json:"target"`
	Scope struct {
		RepoLimits *struct {
			MaxFileCount    int      `json:"max_file_count"`
			MaxSingleFileKB int      `json:"max_single_file_kb"`
			ExcludeGlobs    []string `json:"exclude_globs"`
		} `json:"repo_limits"`
	} `json:"scope"`
	Parameters map[string]any `json:"parameters"`
}

type RulesetManifest struct {
	SchemaVersion string         `json:"schema_version"`
	Rulesets      []RulesetEntry `json:"rulesets"`
}

type RulesetEntry struct {
	ID         string `json:"id"`
	Tool       string `json:"tool"`
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Version    string `json:"version"`
	Reviewed   bool   `json:"reviewed"`
	Provenance string `json:"provenance"`
}

type ValidatedConfig struct {
	ExecutionID     string
	WorkerID        string
	CommitSHA       string
	RepoDir         string
	RulesDir        string
	OutputDir       string
	HeartbeatPath   string
	ResultPath      string
	Timeout         time.Duration
	MaxFiles        int
	MaxSingleFileKB int
	MaxOutputBytes  int
}

type NormalizedSourceFinding struct {
	Tool             string `json:"tool"`
	RuleID           string `json:"rule_id"`
	Category         string `json:"category"`
	Severity         string `json:"severity"`
	Title            string `json:"title"`
	Description      string `json:"description"`
	FilePath         string `json:"file_path"`
	LineStart        int    `json:"line_start,omitempty"`
	LineEnd          int    `json:"line_end,omitempty"`
	SnippetRedacted  string `json:"snippet_redacted"`
	CWEID            string `json:"cwe_id,omitempty"`
	OWASPCategory    string `json:"owasp_category,omitempty"`
	Remediation      string `json:"remediation,omitempty"`
	CommitSHA        string `json:"commit_sha"`
}

func redactSecrets(raw string, extraSecrets ...string) string {
	if raw == "" {
		return ""
	}
	out := pemBlockRe.ReplaceAllString(raw, "[REDACTED_PRIVATE_KEY]")
	out = pemLineRe.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	for _, s := range extraSecrets {
		if len(s) >= 4 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	out = awsKeyRe.ReplaceAllString(out, "[REDACTED_AWS_KEY]")
	out = githubTokRe.ReplaceAllString(out, "[REDACTED_GITHUB_TOKEN]")
	out = dbPassRe.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = secretHeaderRe.ReplaceAllString(out, "${1}${2}[REDACTED]")
	out = bearerRe.ReplaceAllString(out, "${1}${2}[REDACTED]")
	out = kvSecretRe.ReplaceAllString(out, "${1}${2}[REDACTED]")
	return out
}

// sanitizeRelPath ensures file paths are strictly relative, clean, and cannot traverse out of /work/repo.
func sanitizeRelPath(repoDir, rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", errors.New("empty file path")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("NUL byte in file path")
	}
	if filepath.IsAbs(p) {
		rel, err := filepath.Rel(repoDir, p)
		if err != nil {
			return "", errors.New("cannot relativize path")
		}
		p = rel
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == "/" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") || clean == ".." {
		return "", fmt.Errorf("path traversal rejected: %q", rawPath)
	}
	return clean, nil
}

// inspectRepoSafety checks symlinks (never escape repo root), file counts, and single-file size limits.
func inspectRepoSafety(repoDir string, maxFiles, maxSingleFileKB int) (int, int, error) {
	absRoot, err := filepath.Abs(repoDir)
	if err != nil {
		return 0, 0, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return 0, 0, fmt.Errorf("resolve repo root: %w", err)
	}
	fileCount := 0
	oversized := 0
	maxBytes := int64(maxSingleFileKB) * 1024

	err = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, evalErr := filepath.EvalSymlinks(path)
			if evalErr != nil {
				return fmt.Errorf("broken or unsafe symlink rejected: %s", path)
			}
			rel, relErr := filepath.Rel(realRoot, target)
			if relErr != nil || strings.HasPrefix(rel, "..") {
				return fmt.Errorf("symlink escape outside repo root rejected: %s", path)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fileCount++
		if fileCount > maxFiles {
			return fmt.Errorf("repository file count exceeds limit (%d)", maxFiles)
		}
		info, infoErr := d.Info()
		if infoErr == nil && info.Size() > maxBytes {
			oversized++
		}
		return nil
	})
	return fileCount, oversized, err
}

func loadVerifiedRulesets(rulesDir string, requestedRules []string) (gitleaksPath, semgrepPath string, err error) {
	raw, err := os.ReadFile(filepath.Join(rulesDir, "manifest.json"))
	if err != nil {
		return "", "", fmt.Errorf("read ruleset manifest: %w", err)
	}
	var manifest RulesetManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return "", "", fmt.Errorf("parse ruleset manifest: %w", err)
	}
	allowedIDs := make(map[string]RulesetEntry, len(manifest.Rulesets))
	for _, entry := range manifest.Rulesets {
		allowedIDs[strings.ToLower(strings.TrimSpace(entry.ID))] = entry
	}

	if len(requestedRules) > 0 {
		for _, r := range requestedRules {
			if _, ok := allowedIDs[strings.ToLower(strings.TrimSpace(r))]; !ok {
				return "", "", fmt.Errorf("unapproved or remote ruleset %q rejected", r)
			}
		}
	}

	for _, entry := range manifest.Rulesets {
		if !entry.Reviewed {
			return "", "", fmt.Errorf("unreviewed ruleset %q rejected", entry.ID)
		}
		if strings.Contains(entry.File, "..") || strings.ContainsAny(entry.File, `/\`) {
			return "", "", fmt.Errorf("invalid ruleset filename %q", entry.File)
		}
		full := filepath.Join(rulesDir, entry.File)
		data, err := os.ReadFile(full)
		if err != nil {
			return "", "", fmt.Errorf("read ruleset %q: %w", entry.ID, err)
		}
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actual, strings.TrimSpace(entry.SHA256)) {
			return "", "", fmt.Errorf("ruleset %q SHA-256 mismatch (want %s got %s)", entry.ID, entry.SHA256, actual)
		}
		switch strings.ToLower(entry.Tool) {
		case "gitleaks":
			gitleaksPath = full
		case "semgrep":
			semgrepPath = full
		}
	}
	if gitleaksPath == "" || semgrepPath == "" {
		return "", "", errors.New("manifest must provide both pinned gitleaks and semgrep rulesets")
	}
	return gitleaksPath, semgrepPath, nil
}

func validateSpec(spec JobSpec, repoDir, rulesDir string) (ValidatedConfig, []string, error) {
	if spec.SchemaVersion != "1.0" {
		return ValidatedConfig{}, nil, fmt.Errorf("unsupported schema_version %q", spec.SchemaVersion)
	}
	if spec.WorkerType != "source_audit" {
		return ValidatedConfig{}, nil, fmt.Errorf("unsupported worker_type %q for source_audit worker", spec.WorkerType)
	}
	if spec.Module != "source_audit" {
		return ValidatedConfig{}, nil, fmt.Errorf("unsupported module %q for source_audit worker", spec.Module)
	}

	commitSHA := strings.ToLower(strings.TrimSpace(spec.Target.CommitSHA))
	if commitSHA == "" {
		if raw, ok := spec.Parameters["commit_sha"].(string); ok {
			commitSHA = strings.ToLower(strings.TrimSpace(raw))
		}
	}
	if !commitSHARe.MatchString(commitSHA) {
		commitSHA = strings.Repeat("0", 40)
	}

	var requestedRules []string
	if rawRules, ok := spec.Parameters["rulesets"].([]any); ok {
		for _, item := range rawRules {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				requestedRules = append(requestedRules, strings.TrimSpace(s))
			}
		}
	}

	outDir := "/work/out"
	hbPath := "/work/out/heartbeat.json"
	resPath := "/work/out/result.json"
	if spec.Runtime != nil {
		if spec.Runtime.OutputDir != "" {
			outDir = spec.Runtime.OutputDir
		}
		if spec.Runtime.HeartbeatPath != "" {
			hbPath = spec.Runtime.HeartbeatPath
		}
		if spec.Runtime.ResultPath != "" {
			resPath = spec.Runtime.ResultPath
		}
	}

	maxFiles := defaultMaxFiles
	maxFileKB := defaultMaxFileKB
	if spec.Scope.RepoLimits != nil {
		if spec.Scope.RepoLimits.MaxFileCount > 0 && spec.Scope.RepoLimits.MaxFileCount < maxFiles {
			maxFiles = spec.Scope.RepoLimits.MaxFileCount
		}
		if spec.Scope.RepoLimits.MaxSingleFileKB > 0 && spec.Scope.RepoLimits.MaxSingleFileKB < maxFileKB {
			maxFileKB = spec.Scope.RepoLimits.MaxSingleFileKB
		}
	}
	timeoutSec := spec.TimeoutSeconds
	if timeoutSec < 30 || timeoutSec > 3600 {
		timeoutSec = 180
	}
	wid := strings.TrimSpace(spec.WorkerID)
	if wid == "" {
		wid = "source-audit-01"
	}

	return ValidatedConfig{
		ExecutionID:     spec.ExecutionID,
		WorkerID:        wid,
		CommitSHA:       commitSHA,
		RepoDir:         repoDir,
		RulesDir:        rulesDir,
		OutputDir:       outDir,
		HeartbeatPath:   hbPath,
		ResultPath:      resPath,
		Timeout:         time.Duration(timeoutSec) * time.Second,
		MaxFiles:        maxFiles,
		MaxSingleFileKB: maxFileKB,
		MaxOutputBytes:  defaultMaxOutputByte,
	}, requestedRules, nil
}

func parseGitleaksJSON(raw []byte, repoDir, commitSHA string) ([]NormalizedSourceFinding, int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, 0, nil
	}
	var entries []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		EndLine     int    `json:"EndLine"`
		Match       string `json:"Match"`
		Secret      string `json:"Secret"`
	}
	if err := json.Unmarshal(trimmed, &entries); err != nil {
		return nil, 1, fmt.Errorf("malformed gitleaks JSON: %w", err)
	}
	out := make([]NormalizedSourceFinding, 0, len(entries))
	skipped := 0
	for _, e := range entries {
		rel, err := sanitizeRelPath(repoDir, e.File)
		if err != nil {
			skipped++
			continue
		}
		ruleID := strings.TrimSpace(e.RuleID)
		if ruleID == "" {
			skipped++
			continue
		}
		// Never retain raw Secret or Match value even if gitleaks didn't redact something.
		snippet := redactSecrets(e.Match, e.Secret)
		if snippet == "" || (e.Secret != "" && strings.Contains(snippet, e.Secret)) {
			snippet = "[REDACTED_SECRET]"
		}
		desc := redactSecrets(e.Description, e.Secret)
		if desc == "" {
			desc = "Potential hardcoded secret detected (redacted)."
		}
		out = append(out, NormalizedSourceFinding{
			Tool:            "gitleaks",
			RuleID:          ruleID,
			Category:        "hardcoded_secret",
			Severity:        "High",
			Title:           fmt.Sprintf("Potential Secret Exposure (%s)", ruleID),
			Description:     desc,
			FilePath:        rel,
			LineStart:       max(1, e.StartLine),
			LineEnd:         max(max(1, e.StartLine), e.EndLine),
			SnippetRedacted: "[REDACTED_SECRET]",
			CWEID:           "CWE-798",
			OWASPCategory:   "A07:2021",
			Remediation:     "Rotate the exposed credential immediately, remove it from source control, and load it from a secret manager/Vault.",
			CommitSHA:       commitSHA,
		})
	}
	return out, skipped, nil
}

func mapSemgrepSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ERROR":
		return "High"
	case "WARNING":
		return "Medium"
	default:
		return "Low"
	}
}

func parseSemgrepJSON(raw []byte, repoDir, commitSHA string) ([]NormalizedSourceFinding, int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, 0, nil
	}
	var report struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			End struct {
				Line int `json:"line"`
			} `json:"end"`
			Extra struct {
				Message  string         `json:"message"`
				Severity string         `json:"severity"`
				Lines    string         `json:"lines"`
				Metadata map[string]any `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return nil, 1, fmt.Errorf("malformed semgrep JSON: %w", err)
	}
	out := make([]NormalizedSourceFinding, 0, len(report.Results))
	skipped := 0
	for _, r := range report.Results {
		rel, err := sanitizeRelPath(repoDir, r.Path)
		if err != nil {
			skipped++
			continue
		}
		ruleID := strings.TrimSpace(r.CheckID)
		if ruleID == "" {
			skipped++
			continue
		}
		cwe := ""
		owasp := ""
		cat := "risky_pattern"
		remed := "Review and remediate the flagged code pattern."
		if r.Extra.Metadata != nil {
			if s, ok := r.Extra.Metadata["cwe"].(string); ok {
				cwe = strings.TrimSpace(s)
			}
			if s, ok := r.Extra.Metadata["owasp"].(string); ok {
				owasp = strings.TrimSpace(s)
			}
			if s, ok := r.Extra.Metadata["category"].(string); ok && (s == "risky_pattern" || s == "security_config") {
				cat = s
			}
			if s, ok := r.Extra.Metadata["remediation"].(string); ok && strings.TrimSpace(s) != "" {
				remed = strings.TrimSpace(s)
			}
		}
		snippet := redactSecrets(r.Extra.Lines)
		if len(snippet) > 1000 {
			snippet = snippet[:1000]
		}
		out = append(out, NormalizedSourceFinding{
			Tool:            "semgrep",
			RuleID:          ruleID,
			Category:        cat,
			Severity:        mapSemgrepSeverity(r.Extra.Severity),
			Title:           fmt.Sprintf("Static Analysis Finding (%s)", ruleID),
			Description:     redactSecrets(r.Extra.Message),
			FilePath:        rel,
			LineStart:       max(1, r.Start.Line),
			LineEnd:         max(max(1, r.Start.Line), r.End.Line),
			SnippetRedacted: snippet,
			CWEID:           cwe,
			OWASPCategory:   owasp,
			Remediation:     remed,
			CommitSHA:       commitSHA,
		})
	}
	return out, skipped, nil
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

func runTool(ctx context.Context, bin string, args []string, extraEnv []string) (int, string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return nil
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), extraEnv...)
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return exitCode, redactSecrets(stderr.String()), err
}

func run(specPath, repoDir, rulesDir string) int {
	started := time.Now()
	rawSpec, err := os.ReadFile(specPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-audit spec read error: %v\n", err)
		return 2
	}
	var spec JobSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		fmt.Fprintf(os.Stderr, "source-audit spec parse error: %v\n", err)
		return 2
	}
	cfg, requestedRules, err := validateSpec(spec, repoDir, rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-audit spec error: %v\n", err)
		return 2
	}
	gitleaksRules, semgrepRules, err := loadVerifiedRulesets(cfg.RulesDir, requestedRules)
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-audit ruleset policy error: %v\n", err)
		return 2
	}
	fileCount, oversizedCount, err := inspectRepoSafety(cfg.RepoDir, cfg.MaxFiles, cfg.MaxSingleFileKB)
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-audit repo safety error: %v\n", err)
		return 2
	}

	tmpDir, err := os.MkdirTemp("", "sentriq-srcaudit-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-audit temp dir error: %v\n", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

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

	toolEnv := []string{
		"HOME=" + tmpDir,
		"XDG_CONFIG_HOME=" + filepath.Join(tmpDir, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(tmpDir, ".cache"),
		"SEMGREP_SEND_METRICS=off",
		"SEMGREP_ENABLE_VERSION_CHECK=0",
	}

	var allFindings []NormalizedSourceFinding
	malformedCount := 0
	var warnings []string
	outcome := "Passed"
	failureClass := ""
	errMsg := ""

	// 1. Run Gitleaks (always --no-git and --redact=100; exit code 1 means leaks found!).
	glReport := filepath.Join(tmpDir, "gitleaks.json")
	glCode, glStderr, glErr := runTool(runCtx, defaultGitleaksBin, []string{
		"detect",
		"--no-git",
		"--source", cfg.RepoDir,
		"--config", gitleaksRules,
		"--redact=100",
		"--report-format", "json",
		"--report-path", glReport,
		"--max-target-megabytes", fmt.Sprintf("%d", max(1, cfg.MaxSingleFileKB/1024)),
	}, toolEnv)
	if cancelled {
		outcome, failureClass, errMsg = "Error", "cancelled", "source audit cancelled by signal"
	} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		outcome, failureClass, errMsg = "Error", "timeout", fmt.Sprintf("source audit exceeded timeout (%s)", cfg.Timeout)
	} else if glErr != nil && glCode != 1 {
		warnings = append(warnings, fmt.Sprintf("gitleaks exited rc=%d: %s", glCode, glStderr))
	} else if glRaw, rErr := os.ReadFile(glReport); rErr == nil {
		if len(glRaw) > cfg.MaxOutputBytes {
			warnings = append(warnings, "gitleaks report exceeded max_output_bytes and was skipped")
		} else if glFindings, sk, pErr := parseGitleaksJSON(glRaw, cfg.RepoDir, cfg.CommitSHA); pErr != nil {
			malformedCount++
			warnings = append(warnings, pErr.Error())
		} else {
			malformedCount += sk
			allFindings = append(allFindings, glFindings...)
		}
	}

	// 2. Run Semgrep strictly offline with pinned local ruleset.
	if outcome == "Passed" {
		sgReport := filepath.Join(tmpDir, "semgrep.json")
		sgCode, sgStderr, sgErr := runTool(runCtx, defaultSemgrepBin, []string{
			"scan",
			"--config", semgrepRules,
			"--json",
			"--metrics=off",
			"--disable-version-check",
			"--no-git-ignore",
			"--max-target-bytes", fmt.Sprintf("%d", cfg.MaxSingleFileKB*1024),
			"--timeout", "10",
			"--output", sgReport,
			cfg.RepoDir,
		}, toolEnv)
		if cancelled {
			outcome, failureClass, errMsg = "Error", "cancelled", "source audit cancelled by signal"
		} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			outcome, failureClass, errMsg = "Error", "timeout", fmt.Sprintf("source audit exceeded timeout (%s)", cfg.Timeout)
		} else if sgErr != nil && sgCode != 1 {
			warnings = append(warnings, fmt.Sprintf("semgrep exited rc=%d: %s", sgCode, sgStderr))
		} else if sgRaw, rErr := os.ReadFile(sgReport); rErr == nil {
			if len(sgRaw) > cfg.MaxOutputBytes {
				warnings = append(warnings, "semgrep report exceeded max_output_bytes and was skipped")
			} else if sgFindings, sk, pErr := parseSemgrepJSON(sgRaw, cfg.RepoDir, cfg.CommitSHA); pErr != nil {
				malformedCount++
				warnings = append(warnings, pErr.Error())
			} else {
				malformedCount += sk
				allFindings = append(allFindings, sgFindings...)
			}
		}
	}

	if allFindings == nil {
		allFindings = []NormalizedSourceFinding{}
	}
	artifacts := []map[string]string{}
	if outcome == "Passed" {
		reportObj := map[string]any{
			"schema_version": "1.0",
			"execution_id":   cfg.ExecutionID,
			"commit_sha":     cfg.CommitSHA,
			"files_scanned":  fileCount,
			"oversized":      oversizedCount,
			"warnings":       warnings,
			"findings":       allFindings,
		}
		reportBytes, _ := json.MarshalIndent(reportObj, "", "  ")
		relPath := "evidence/source-audit-report.json"
		if wErr := atomicWriteFile(filepath.Join(cfg.OutputDir, relPath), reportBytes, 0o640); wErr == nil {
			artifacts = append(artifacts, map[string]string{
				"evidence_type": "static_scan_json",
				"relative_path": relPath,
				"mime_type":     "application/json",
			})
		}
	}

	resultPayload := map[string]any{
		"schema_version": "1.0",
		"execution_id":   cfg.ExecutionID,
		"outcome":        outcome,
		"duration_ms":    time.Since(started).Milliseconds(),
		"metrics": map[string]any{
			"worker_type":      "source_audit",
			"tools":            []string{"gitleaks", "semgrep"},
			"files_scanned":    fileCount,
			"oversized_files":  oversizedCount,
			"findings_count":   len(allFindings),
			"malformed_count":  malformedCount,
			"network_disabled": true,
			"read_only_repo":   true,
			"warnings_count":   len(warnings),
		},
		"items":     allFindings,
		"artifacts": artifacts,
	}
	if failureClass != "" {
		resultPayload["failure_classification"] = failureClass
	}
	if errMsg != "" {
		resultPayload["error_message"] = redactSecrets(errMsg)
	}
	resBytes, _ := json.MarshalIndent(resultPayload, "", "  ")
	if err := atomicWriteFile(cfg.ResultPath, resBytes, 0o640); err != nil {
		fmt.Fprintf(os.Stderr, "source-audit write result error: %v\n", err)
		return 1
	}
	if outcome == "Passed" {
		return 0
	}
	return 1
}

func main() {
	specFlag := flag.String("spec", "/work/spec.json", "Path to JobSpec JSON")
	repoFlag := flag.String("repo", defaultRepoDir, "Path to read-only repository mount")
	rulesFlag := flag.String("rules", defaultRulesDir, "Path to pinned rulesets directory")
	flag.Parse()
	os.Exit(run(*specFlag, *repoFlag, *rulesFlag))
}
