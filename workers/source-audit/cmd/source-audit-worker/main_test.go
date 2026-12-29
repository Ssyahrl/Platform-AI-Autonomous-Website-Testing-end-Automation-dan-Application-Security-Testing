package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitleaksParsingRedactsAllSecrets(t *testing.T) {
	t.Parallel()
	fakeAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	raw, _ := json.Marshal([]map[string]any{
		{
			"RuleID":      "sentriq-aws-access-key-id",
			"Description": "Detected key " + fakeAWS,
			"File":        "/work/repo/config/settings.py",
			"StartLine":   12,
			"EndLine":     12,
			"Match":       "aws_key = \"" + fakeAWS + "\"",
			"Secret":      fakeAWS,
		},
		{
			"RuleID":      "sentriq-github-token",
			"Description": "Detected token " + fakeGH,
			"File":        "../../etc/passwd",
			"StartLine":   1,
			"EndLine":     1,
			"Match":       fakeGH,
			"Secret":      fakeGH,
		},
	})
	findings, skipped, err := parseGitleaksJSON(raw, "/work/repo", strings.Repeat("a", 40))
	if err != nil {
		t.Fatalf("parseGitleaksJSON: %v", err)
	}
	if len(findings) != 1 || skipped != 1 {
		t.Fatalf("expected 1 finding and 1 traversal skipped, got %d/%d", len(findings), skipped)
	}
	out, _ := json.Marshal(findings)
	if strings.Contains(string(out), fakeAWS) || strings.Contains(string(out), fakeGH) {
		t.Fatalf("raw secret leaked in parsed gitleaks finding: %s", out)
	}
	if findings[0].FilePath != "config/settings.py" || findings[0].SnippetRedacted != "[REDACTED_SECRET]" {
		t.Fatalf("unexpected finding shape: %+v", findings[0])
	}
}

func TestSemgrepParsingAndMalformedRejection(t *testing.T) {
	t.Parallel()
	if _, _, err := parseSemgrepJSON([]byte("{not-json"), "/work/repo", strings.Repeat("b", 40)); err == nil {
		t.Fatal("expected malformed semgrep JSON rejected")
	}
	raw := []byte(`{
		"results": [
			{
				"check_id": "sentriq-py-eval-exec",
				"path": "/work/repo/app/main.py",
				"start": {"line": 5},
				"end": {"line": 5},
				"extra": {
					"message": "Avoid eval()",
					"severity": "ERROR",
					"lines": "eval(user_input) # password=SuperSecretVal99",
					"metadata": {"cwe": "CWE-94", "owasp": "A03:2021", "category": "risky_pattern"}
				}
			},
			{
				"check_id": "sentriq-traversal",
				"path": "/work/repo/../outside.py",
				"start": {"line": 1},
				"end": {"line": 1},
				"extra": {"message": "bad", "severity": "WARNING", "lines": "x"}
			}
		]
	}`)
	findings, skipped, err := parseSemgrepJSON(raw, "/work/repo", strings.Repeat("b", 40))
	if err != nil {
		t.Fatalf("parseSemgrepJSON: %v", err)
	}
	if len(findings) != 1 || skipped != 1 {
		t.Fatalf("expected 1 finding and 1 traversal skipped, got %d/%d", len(findings), skipped)
	}
	if strings.Contains(findings[0].SnippetRedacted, "SuperSecretVal99") {
		t.Fatalf("secret leaked in semgrep snippet: %s", findings[0].SnippetRedacted)
	}
}

func TestRulesetHashTamperingAndUnapprovedRejection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	glData := []byte("title = 'gl'\n")
	sgData := []byte("rules: []\n")
	glSum := sha256.Sum256(glData)
	sgSum := sha256.Sum256(sgData)
	_ = os.WriteFile(filepath.Join(dir, "gl.toml"), glData, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "sg.yaml"), sgData, 0o600)
	m := RulesetManifest{
		SchemaVersion: "1.0",
		Rulesets: []RulesetEntry{
			{ID: "gl", Tool: "gitleaks", File: "gl.toml", SHA256: hex.EncodeToString(glSum[:]), Reviewed: true},
			{ID: "sg", Tool: "semgrep", File: "sg.yaml", SHA256: hex.EncodeToString(sgSum[:]), Reviewed: true},
		},
	}
	mb, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o600)

	if _, _, err := loadVerifiedRulesets(dir, []string{"gl", "sg"}); err != nil {
		t.Fatalf("expected valid rulesets accepted, got %v", err)
	}
	if _, _, err := loadVerifiedRulesets(dir, []string{"https://evil.invalid/rules.yaml"}); err == nil {
		t.Fatal("expected unapproved remote ruleset rejected")
	}
	_ = os.WriteFile(filepath.Join(dir, "sg.yaml"), []byte("rules: [tampered]\n"), 0o600)
	if _, _, err := loadVerifiedRulesets(dir, nil); err == nil {
		t.Fatal("expected tampered ruleset SHA-256 mismatch rejected")
	}
}

func TestRepoSafetyRejectsSymlinkEscapeAndFileLimit(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("outside"), 0o600)
	_ = os.Symlink(outside, filepath.Join(repo, "escape.txt"))
	if _, _, err := inspectRepoSafety(repo, 100, 1024); err == nil {
		t.Fatal("expected symlink escape outside repo root rejected")
	}

	repo2 := t.TempDir()
	for i := 0; i < 3; i++ {
		_ = os.WriteFile(filepath.Join(repo2, "f"+string(rune('a'+i))+".txt"), []byte("ok"), 0o600)
	}
	if _, _, err := inspectRepoSafety(repo2, 2, 1024); err == nil {
		t.Fatal("expected file count limit exceeded error")
	}
}
