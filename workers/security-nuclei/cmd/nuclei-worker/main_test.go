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

func TestInspectTemplateSafetyClassifiesCorrectly(t *testing.T) {
	t.Parallel()

	safe := `
id: safe-hdr
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	if cls, err := inspectTemplateSafety([]byte(safe)); err != nil || cls != ClassSafePassive {
		t.Fatalf("expected SAFE_PASSIVE, got cls=%s err=%v", cls, err)
	}

	for name, body := range map[string]string{
		"post_method": "http:\n  - method: POST\n    path:\n      - \"{{BaseURL}}\"\n",
		"raw_request": "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n",
		"payloads":    "http:\n  - method: GET\n    payloads:\n      p: [a]\n",
		"interactsh":  "http:\n  - method: GET\n    path:\n      - \"{{interactsh-url}}\"\n",
		"code_proto":  "code:\n  - engine: [sh]\n",
		"no_get":      "http:\n  - path:\n      - \"{{BaseURL}}\"\n",
	} {
		if cls, err := inspectTemplateSafety([]byte(body)); err == nil || cls == ClassSafePassive {
			t.Fatalf("%s: expected rejection, got cls=%s err=%v", name, cls, err)
		}
	}
}

func TestTemplateAllowlistAndSHA256Verification(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	goodYAML := []byte("id: good\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n")
	sum := sha256.Sum256(goodYAML)
	_ = os.WriteFile(filepath.Join(dir, "good.yaml"), goodYAML, 0o600)

	manifest := TemplateManifest{
		SchemaVersion: "1.0",
		Templates: []TemplateEntry{
			{ID: "good", File: "good.yaml", Classification: ClassSafePassive, SHA256: hex.EncodeToString(sum[:]), Reviewed: true},
			{ID: "active-one", File: "good.yaml", Classification: ClassSafeActive, SHA256: hex.EncodeToString(sum[:]), Reviewed: true},
		},
	}
	b, _ := json.Marshal(manifest)
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o600)

	// Allowlisted SAFE_PASSIVE succeeds.
	paths, entries, err := loadVerifiedPassiveTemplates(dir, []string{"good"})
	if err != nil || len(paths) != 1 || len(entries) != 1 {
		t.Fatalf("expected 1 verified template, got %v %v err=%v", paths, entries, err)
	}
	// Unknown template fails closed.
	if _, _, err := loadVerifiedPassiveTemplates(dir, []string{"evil-remote"}); err == nil {
		t.Fatal("expected unknown template rejected")
	}
	// SAFE_ACTIVE template fails closed in E7-T03.
	if _, _, err := loadVerifiedPassiveTemplates(dir, []string{"active-one"}); err == nil {
		t.Fatal("expected SAFE_ACTIVE template rejected")
	}
	// Tampered template breaks SHA-256 verification.
	_ = os.WriteFile(filepath.Join(dir, "good.yaml"), append(goodYAML, '\n'), 0o600)
	if _, _, err := loadVerifiedPassiveTemplates(dir, []string{"good"}); err == nil {
		t.Fatal("expected tampered template SHA-256 mismatch")
	}
}

func TestValidateSpecFailClosedAndScopeFiltering(t *testing.T) {
	t.Parallel()
	var spec JobSpec
	spec.SchemaVersion = "1.0"
	spec.ExecutionID = "11111111-1111-4111-8111-111111111111"
	spec.WorkerType = "nuclei"
	spec.Module = "security"
	spec.Target.URL = "http://dummy-shop.lab:3000/"
	spec.Scope.AllowedHosts = []string{"dummy-shop.lab:3000"}
	spec.Scope.IncludePaths = []string{"/*"}
	spec.Scope.ExcludePaths = []string{"/admin/*"}
	spec.Scope.AllowedMethods = []string{"GET"}
	spec.Runtime = &struct {
		ProxyURL       string `json:"proxy_url"`
		ProxyTokenFile string `json:"proxy_token_file"`
		HeartbeatPath  string `json:"heartbeat_path"`
		ResultPath     string `json:"result_path"`
		OutputDir      string `json:"output_dir"`
	}{
		ProxyURL:       "http://sentriq-egress-proxy:3128",
		ProxyTokenFile: "/work/secrets/proxy.token",
	}
	spec.Parameters = map[string]any{
		"scan_mode": "passive",
		"seed_urls": []any{"http://dummy-shop.lab:3000/login", "http://evil.invalid/steal", "http://dummy-shop.lab:3000/admin/secret"},
	}

	cfg, err := validateSpec(spec)
	if err != nil {
		t.Fatalf("validateSpec valid: %v", err)
	}
	if len(cfg.SeedURLs) != 2 || len(cfg.RejectedSeeds) != 2 {
		t.Fatalf("unexpected seeds: valid=%v rejected=%v", cfg.SeedURLs, cfg.RejectedSeeds)
	}

	// Active scan forbidden.
	spec.Scope.AllowActiveScan = true
	if _, err := validateSpec(spec); err == nil {
		t.Fatal("expected allow_active_scan=true rejected")
	}
	spec.Scope.AllowActiveScan = false
	spec.Parameters["scan_mode"] = "active"
	if _, err := validateSpec(spec); err == nil {
		t.Fatal("expected scan_mode=active rejected")
	}
}

func TestParseAndScrubJSONLHandlesMalformedOutOfScopeAndSecrets(t *testing.T) {
	t.Parallel()
	activeScopeAllowed = []string{"dummy-shop.lab:3000"}
	activeScopeInclude = []string{"/*"}
	activeScopeExclude = []string{"/admin/*"}

	raw := strings.Join([]string{
		`{not-valid-json`,
		`{"template-id":"sentriq-missing-csp","matched-at":"http://evil.invalid/x","info":{"name":"Evil","severity":"low"}}`,
		`{"template-id":"sentriq-missing-csp","matched-at":"http://dummy-shop.lab:3000/?token=secretq999","info":{"name":"Missing CSP","severity":"low","description":"Authorization: Bearer tok_secret_abc123456 proxy=myproxytok999"}}`,
	}, "\n")
	clean, items, mal, dropped := parseAndScrubJSONL([]byte(raw), ValidatedConfig{}, "myproxytok999")
	if mal != 1 || dropped != 1 || len(items) != 1 {
		t.Fatalf("expected mal=1 dropped=1 items=1, got mal=%d dropped=%d items=%d", mal, dropped, len(items))
	}
	s := string(clean)
	if strings.Contains(s, "myproxytok999") || strings.Contains(s, "tok_secret_abc123456") || strings.Contains(s, "secretq999") {
		t.Fatalf("secret leaked in scrubbed JSONL: %s", s)
	}
}
