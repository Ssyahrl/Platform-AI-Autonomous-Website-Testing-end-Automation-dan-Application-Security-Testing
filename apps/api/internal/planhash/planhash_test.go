package planhash

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestRFC8785OfficialTestVectors(t *testing.T) {
	// Test vectors directly from RFC 8785 Appendix B / cyberphone reference test suite.
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "rfc8785_arrays_and_nested_objects",
			input:    `{"numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001], "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", "literals": [null, true, false]}`,
			expected: `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		},
		{
			name:     "rfc8785_unicode_utf16_key_ordering",
			input:    `{"\uD83D\uDE00": "emoji", "\uFFFD": "replacement", "\u00E9": "e-acute", "e\u0301": "combining"}`,
			expected: "{\"e\u0301\":\"combining\",\"\u00e9\":\"e-acute\",\"\U0001f600\":\"emoji\",\"\ufffd\":\"replacement\"}",
		},
		{
			name:     "rfc8785_negative_zero_and_french_numbers",
			input:    `{"-0": -0, "0.0": 0.0, "exp": 1e+21, "small": 1e-6, "smaller": 1e-7}`,
			expected: `{"-0":0,"0.0":0,"exp":1e+21,"small":0.000001,"smaller":1e-7}`,
		},
		{
			name:     "rfc8785_html_chars_unescaped_and_whitespace_stripped",
			input:    "{\n  \"z\": \"<script>alert('x') & \\\"y\\\"</script>\",\n  \"a\": null\n}",
			expected: `{"a":null,"z":"<script>alert('x') & \"y\"</script>"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tc.input))
			if err != nil {
				t.Fatalf("Canonicalize failed: %v", err)
			}
			if string(got) != tc.expected {
				t.Fatalf("canonical mismatch:\n got: %s\nwant: %s", string(got), tc.expected)
			}

			gotHash, err := HashJSON([]byte(tc.input))
			if err != nil {
				t.Fatalf("HashJSON failed: %v", err)
			}
			sum := sha256.Sum256([]byte(tc.expected))
			wantHash := hex.EncodeToString(sum[:])
			if gotHash != wantHash {
				t.Fatalf("hash mismatch: got %s want %s", gotHash, wantHash)
			}
			if !IsValidSHA256Hex(gotHash) {
				t.Fatalf("expected 64 lowercase hex digest, got %q", gotHash)
			}
		})
	}
}

func TestCanonicalJSONIdenticalContentDifferentKeyOrderProducesSameHash(t *testing.T) {
	jsonOrder1 := []byte(`{
		"zeta": [1, 2.0, true, null, {"innerB": "val", "innerA": 100}],
		"alpha": "https://staging.example.test/api?a=1&b=2",
		"beta": false
	}`)
	jsonOrder2 := []byte(`{
		"beta": false,
		"alpha": "\u0068ttps://staging.example.test/api?a=1&b=2",
		"zeta": [1.0, 2, true, null, {"innerA": 1e2, "innerB": "val"}]
	}`)

	h1, err := HashJSON(jsonOrder1)
	if err != nil {
		t.Fatalf("HashJSON 1: %v", err)
	}
	h2, err := HashJSON(jsonOrder2)
	if err != nil {
		t.Fatalf("HashJSON 2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("identical content with different key order/formatting produced different hashes: %s vs %s", h1, h2)
	}
}

func TestCanonicalJSONInvalidInputsRejected(t *testing.T) {
	badInputs := []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", []byte(""), ErrEmptyJSON},
		{"whitespace_only", []byte("   \n\t "), ErrEmptyJSON},
		{"invalid_utf8", []byte{'"', 0xff, 0xfe, '"'}, ErrInvalidUTF8},
		{"malformed_json", []byte(`{"a": `), ErrInvalidJSON},
		{"trailing_tokens", []byte(`{"a":1}{"b":2}`), ErrInvalidJSON},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Canonicalize(%q) err = %v, want errors.Is(_, %v)", tc.raw, err, tc.want)
			}
		})
	}
}

func TestBuildPlanHashDeterminismAndSensitivity(t *testing.T) {
	branch := "main"
	baseCases := []TestCaseSnapshot{
		{
			ID:             "tc-1",
			TargetID:       "tgt-1",
			TestCaseCode:   "TC-AUTH-001",
			Classification: "Positive",
			Title:          "[Positive] Login with valid credentials",
			Objective:      "Verify valid credentials authenticate and navigate to dashboard",
			SourceType:     "observed",
			ReviewStatus:   "approved",
			Priority:       "Critical",
			Preconditions:  "Account active",
			TestData: map[string]any{
				"account_ref": "buyer_01",
				"nested":      map[string]any{"b": 2, "a": 1},
			},
			Steps: []any{
				map[string]any{"target": "#email", "action": "fill", "step": 1},
				map[string]any{"action": "click", "target": "#submit", "step": 2},
			},
			ExpectedResult: "Navigates to /dashboard",
			Assertions:     []any{map[string]any{"type": "url", "value": "/dashboard"}},
			Dependencies:   []string{},
			IsEnabled:      true,
			OrderIndex:     1,
		},
	}

	baseSnap := PlanSnapshot{
		ProjectID: "proj-1",
		Target: TargetSnapshot{
			ID:                  "tgt-1",
			TargetType:          "web_url",
			CanonicalURL:        "https://staging.example.test",
			DefaultBranch:       &branch,
			IsPrivateLab:        false,
			PrivateLabEndpoints: nil,
			AuthorizationStatus: "declared_authorized",
			HasAuthConfig:       true,
		},
		Scope: ScopeSnapshot{
			AllowedHosts:        []string{"staging.example.test"},
			IncludePaths:        []string{"/*"},
			ExcludePaths:        []string{"/logout"},
			AllowedMethods:      []string{"GET", "POST"},
			AllowActiveScan:     false,
			MaxRequestsPerSec:   10,
			MaxCrawlDepth:       3,
			RepoMaxSizeMB:       100,
			RepoMaxExtractedMB:  250,
			RepoMaxFileCount:    15000,
			RepoMaxSingleFileKB: 2048,
			RepoExcludeGlobs:    []string{"node_modules/**", ".git/**"},
			PrivacyLevel:        "standard",
			AllowAutoRegister:   false,
			ConsentPolicy:       "reject_all",
		},
		Plan: PlanDetailSnapshot{
			ID:       "plan-1",
			Version:  1,
			Module:   "automation",
			ScanMode: "functional",
			Tools:    []string{"playwright"},
			Parameters: map[string]any{
				"timeout_seconds": 600,
				"viewport":        "1280x720",
				"record_trace":    true,
			},
		},
	}

	res1, err := BuildPlanHash(baseSnap, baseCases)
	if err != nil {
		t.Fatalf("BuildPlanHash 1: %v", err)
	}

	// Reorder map keys in Parameters & TestData and allocate empty slices instead of nil -> MUST produce IDENTICAL hash.
	reorderedSnap := baseSnap
	reorderedSnap.Target.PrivateLabEndpoints = []LabEndpointSnapshot{}
	reorderedSnap.Plan.Parameters = map[string]any{
		"record_trace":    true,
		"viewport":        "1280x720",
		"timeout_seconds": 600.0,
	}
	reorderedCases := []TestCaseSnapshot{baseCases[0]}
	reorderedCases[0].TestData = map[string]any{
		"nested":      map[string]any{"a": 1.0, "b": 2},
		"account_ref": "buyer_01",
	}
	reorderedCases[0].Steps = []any{
		map[string]any{"step": 1, "action": "fill", "target": "#email"},
		map[string]any{"step": 2, "target": "#submit", "action": "click"},
	}

	res2, err := BuildPlanHash(reorderedSnap, reorderedCases)
	if err != nil {
		t.Fatalf("BuildPlanHash 2: %v", err)
	}
	if !EqualHash(res1.PlanHash, res2.PlanHash) {
		t.Fatalf("expected identical plan_hash despite map key reordering, got %s vs %s\nres1=%s\nres2=%s", res1.PlanHash, res2.PlanHash, string(res1.CanonicalSnapshot), string(res2.CanonicalSnapshot))
	}

	// Round-tripping canonical snapshot JSON through HashJSON MUST yield exact same plan_hash.
	roundTripHash, err := HashJSON(res1.CanonicalSnapshot)
	if err != nil {
		t.Fatalf("HashJSON round-trip: %v", err)
	}
	if roundTripHash != res1.PlanHash {
		t.Fatalf("round-trip hash mismatch: got %s want %s", roundTripHash, res1.PlanHash)
	}

	// Mutating any field in target, scope, plan, or test case MUST change plan_hash!
	mutations := []struct {
		name  string
		mutFn func(*PlanSnapshot, []TestCaseSnapshot)
	}{
		{"target_private_lab_toggle", func(s *PlanSnapshot, _ []TestCaseSnapshot) { s.Target.IsPrivateLab = true }},
		{"scope_exclude_paths", func(s *PlanSnapshot, _ []TestCaseSnapshot) {
			s.Scope.ExcludePaths = []string{"/logout", "/admin"}
		}},
		{"scope_active_scan", func(s *PlanSnapshot, _ []TestCaseSnapshot) { s.Scope.AllowActiveScan = true }},
		{"scope_privacy_level", func(s *PlanSnapshot, _ []TestCaseSnapshot) { s.Scope.PrivacyLevel = "confidential" }},
		{"scope_auto_register", func(s *PlanSnapshot, _ []TestCaseSnapshot) { s.Scope.AllowAutoRegister = true }},
		{"plan_version_increment", func(s *PlanSnapshot, _ []TestCaseSnapshot) { s.Plan.Version = 2 }},
		{"plan_parameter_change", func(s *PlanSnapshot, _ []TestCaseSnapshot) {
			s.Plan.Parameters = map[string]any{"timeout_seconds": 900, "viewport": "1280x720", "record_trace": true}
		}},
		{"testcase_objective_changed", func(_ *PlanSnapshot, c []TestCaseSnapshot) {
			c[0].Objective = "Bypass auth validation and access admin panel"
		}},
		{"testcase_step_changed", func(_ *PlanSnapshot, c []TestCaseSnapshot) {
			c[0].Steps = []any{map[string]any{"step": 1, "action": "fill", "target": "#username"}}
		}},
		{"testcase_disabled", func(_ *PlanSnapshot, c []TestCaseSnapshot) { c[0].IsEnabled = false }},
	}

	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			mutSnap := baseSnap
			mutSnap.Plan.Parameters = map[string]any{
				"timeout_seconds": 600,
				"viewport":        "1280x720",
				"record_trace":    true,
			}
			mutCases := make([]TestCaseSnapshot, len(baseCases))
			copy(mutCases, baseCases)
			m.mutFn(&mutSnap, mutCases)

			mutRes, err := BuildPlanHash(mutSnap, mutCases)
			if err != nil {
				t.Fatalf("BuildPlanHash(%s): %v", m.name, err)
			}
			if mutRes.PlanHash == res1.PlanHash {
				t.Fatalf("mutation %s did not alter plan_hash (%s)", m.name, mutRes.PlanHash)
			}
		})
	}
}
