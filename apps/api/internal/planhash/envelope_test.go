package planhash

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func baseTestTargetAndScope() (TargetSnapshot, ScopeSnapshot) {
	return TargetSnapshot{
		ID:                  "22222222-2222-4222-8222-222222222222",
		TargetType:          "web_url",
		CanonicalURL:        "https://staging.example.test",
		IsPrivateLab:        false,
		PrivateLabEndpoints: []LabEndpointSnapshot{},
		AuthorizationStatus: "declared_authorized",
		HasAuthConfig:       true,
	}, ScopeSnapshot{
		AllowedHosts:        []string{"staging.example.test", "api.staging.example.test"},
		IncludePaths:        []string{"/*"},
		ExcludePaths:        []string{"/logout", "/admin/*"},
		AllowedMethods:      []string{"GET", "POST", "PUT"},
		AllowActiveScan:     false,
		MaxRequestsPerSec:   10,
		MaxCrawlDepth:       3,
		RepoMaxSizeMB:       100,
		RepoMaxExtractedMB:  250,
		RepoMaxFileCount:    15000,
		RepoMaxSingleFileKB: 2048,
		RepoExcludeGlobs:    []string{},
		PrivacyLevel:        "standard",
		AllowAutoRegister:   false,
		ConsentPolicy:       "reject_all",
	}
}

func baseTestEnvelope() AutonomousEnvelope {
	return AutonomousEnvelope{
		Mode:                 EnvelopeModeHybrid,
		AllowedHosts:         []string{"staging.example.test"},
		IncludePaths:         []string{"/*"},
		ExcludePaths:         []string{"/logout", "/admin/*"},
		AllowedMethods:       []string{"GET", "POST"},
		MutationPolicy:       MutationPolicyFormTestBounded,
		MaxPages:             25,
		MaxReasoningSteps:    60,
		MaxReplans:           3,
		RepeatStateLimit:     2,
		AuthorizedAccountIDs: []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
	}
}

// TestStaticPlanHash12BackwardCompatibilityGolden locks the exact RFC 8785 byte stream and SHA-256
// digest of a static schema_version="1.2" plan so adding 1.3 never mutates 1.2 approvals/hashes.
func TestStaticPlanHash12BackwardCompatibilityGolden(t *testing.T) {
	t.Parallel()

	snap := PlanSnapshot{
		ProjectID: "11111111-1111-4111-8111-111111111111",
		Target: TargetSnapshot{
			ID:                  "22222222-2222-4222-8222-222222222222",
			TargetType:          "web_url",
			CanonicalURL:        "https://staging.example.test",
			IsPrivateLab:        false,
			PrivateLabEndpoints: []LabEndpointSnapshot{},
			AuthorizationStatus: "declared_authorized",
			HasAuthConfig:       false,
		},
		Scope: ScopeSnapshot{
			AllowedHosts:        []string{"staging.example.test"},
			IncludePaths:        []string{"/*"},
			ExcludePaths:        []string{"/logout"},
			AllowedMethods:      []string{"GET"},
			AllowActiveScan:     false,
			MaxRequestsPerSec:   5,
			MaxCrawlDepth:       2,
			RepoMaxSizeMB:       100,
			RepoMaxExtractedMB:  250,
			RepoMaxFileCount:    15000,
			RepoMaxSingleFileKB: 2048,
			RepoExcludeGlobs:    []string{},
			PrivacyLevel:        "standard",
			AllowAutoRegister:   false,
			ConsentPolicy:       "reject_all",
		},
		Plan: PlanDetailSnapshot{
			ID:         "33333333-3333-4333-8333-333333333333",
			Version:    1,
			Module:     "exploration",
			ScanMode:   "exploration",
			Tools:      []string{"playwright"},
			Parameters: map[string]any{"timeout_seconds": 600},
		},
	}

	const expectedEmptyCasesDigest = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
	const expectedCanonical12 = `{"plan":{"id":"33333333-3333-4333-8333-333333333333","module":"exploration","parameters":{"timeout_seconds":600},"scan_mode":"exploration","test_cases_digest":"` + expectedEmptyCasesDigest + `","tools":["playwright"],"version":1},"project_id":"11111111-1111-4111-8111-111111111111","schema_version":"1.2","scope":{"allow_active_scan":false,"allow_auto_register":false,"allowed_hosts":["staging.example.test"],"allowed_methods":["GET"],"consent_policy":"reject_all","exclude_paths":["/logout"],"include_paths":["/*"],"max_crawl_depth":2,"max_requests_per_sec":5,"privacy_level":"standard","repo_exclude_globs":[],"repo_max_extracted_mb":250,"repo_max_file_count":15000,"repo_max_single_file_kb":2048,"repo_max_size_mb":100},"target":{"authorization_status":"declared_authorized","canonical_url":"https://staging.example.test","default_branch":null,"has_auth_config":false,"id":"22222222-2222-4222-8222-222222222222","is_private_lab":false,"private_lab_endpoints":[],"target_type":"web_url"}}`

	rawSum := sha256.Sum256([]byte(expectedCanonical12))
	expectedGoldenHash := hex.EncodeToString(rawSum[:])

	resImplicit, err := BuildPlanHash(snap, nil)
	if err != nil {
		t.Fatalf("BuildPlanHash implicit 1.2: %v", err)
	}
	snapExplicit := snap
	snapExplicit.SchemaVersion = SchemaVersionStatic
	resExplicit, err := BuildPlanHash(snapExplicit, nil)
	if err != nil {
		t.Fatalf("BuildPlanHash explicit 1.2: %v", err)
	}

	if string(resImplicit.CanonicalSnapshot) != expectedCanonical12 {
		t.Fatalf("canonical 1.2 bytes drifted!\ngot:  %s\nwant: %s", string(resImplicit.CanonicalSnapshot), expectedCanonical12)
	}
	if strings.Contains(string(resImplicit.CanonicalSnapshot), "autonomous_envelope") {
		t.Fatalf("static 1.2 snapshot MUST omit autonomous_envelope: %s", string(resImplicit.CanonicalSnapshot))
	}
	if resImplicit.PlanHash != expectedGoldenHash || resExplicit.PlanHash != expectedGoldenHash {
		t.Fatalf("golden 1.2 hash mismatch: implicit=%s explicit=%s want=%s", resImplicit.PlanHash, resExplicit.PlanHash, expectedGoldenHash)
	}
	if string(resImplicit.CanonicalSnapshot) != string(resExplicit.CanonicalSnapshot) {
		t.Fatal("implicit vs explicit 1.2 canonical snapshot mismatch")
	}
}

func TestAutonomousPlanHash13DeterminismAndSensitivity(t *testing.T) {
	t.Parallel()

	tgt, sc := baseTestTargetAndScope()
	env1 := baseTestEnvelope()

	// Different slice order, duplicate items, whitespace, and casing MUST normalize to identical 1.3 hash.
	env2 := AutonomousEnvelope{
		Mode:                 " autonomous_hybrid ",
		AllowedHosts:         []string{"STAGING.EXAMPLE.TEST", "staging.example.test"},
		IncludePaths:         []string{" /* "},
		ExcludePaths:         []string{"/admin/*", "/logout"},
		AllowedMethods:       []string{"post", "GET"},
		MutationPolicy:       MutationPolicyFormTestBounded,
		MaxPages:             25,
		MaxReasoningSteps:    60,
		MaxReplans:           3,
		RepeatStateLimit:     2,
		AuthorizedAccountIDs: []string{"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
	}

	build := func(env AutonomousEnvelope) Result {
		e := env
		res, err := BuildPlanHash(PlanSnapshot{
			SchemaVersion: SchemaVersionAutonomous,
			ProjectID:     "11111111-1111-4111-8111-111111111111",
			Target:        tgt,
			Scope:         sc,
			Plan: PlanDetailSnapshot{
				ID:                 "33333333-3333-4333-8333-333333333333",
				Version:            1,
				Module:             "automation",
				ScanMode:           "functional",
				Tools:              []string{"playwright"},
				Parameters:         map[string]any{"timeout_seconds": 900},
				AutonomousEnvelope: &e,
			},
		}, nil)
		if err != nil {
			t.Fatalf("BuildPlanHash 1.3: %v", err)
		}
		return res
	}

	r1 := build(env1)
	r2 := build(env2)
	if r1.PlanHash != r2.PlanHash || string(r1.CanonicalSnapshot) != string(r2.CanonicalSnapshot) {
		t.Fatalf("1.3 normalization not deterministic:\nr1=%s\nr2=%s", string(r1.CanonicalSnapshot), string(r2.CanonicalSnapshot))
	}
	if !strings.Contains(string(r1.CanonicalSnapshot), `"schema_version":"1.3"`) || !strings.Contains(string(r1.CanonicalSnapshot), `"autonomous_envelope":{`) {
		t.Fatalf("expected schema_version=1.3 and autonomous_envelope in snapshot: %s", string(r1.CanonicalSnapshot))
	}

	// Mutating each of the 11 envelope fields individually MUST produce a distinct plan_hash.
	mutations := []struct {
		name string
		mut  func(*AutonomousEnvelope)
	}{
		{"mode", func(e *AutonomousEnvelope) { e.Mode = EnvelopeModeTesting }},
		{"allowed_hosts", func(e *AutonomousEnvelope) { e.AllowedHosts = []string{"api.staging.example.test"} }},
		{"include_paths", func(e *AutonomousEnvelope) { e.IncludePaths = []string{"/app/*"} }},
		{"exclude_paths", func(e *AutonomousEnvelope) { e.ExcludePaths = []string{"/logout", "/admin/*", "/billing/*"} }},
		{"allowed_methods", func(e *AutonomousEnvelope) { e.AllowedMethods = []string{"GET"} }},
		{"mutation_policy", func(e *AutonomousEnvelope) {
			e.AllowedMethods = []string{"GET"}
			e.MutationPolicy = MutationPolicyReadOnly
		}},
		{"max_pages", func(e *AutonomousEnvelope) { e.MaxPages = 24 }},
		{"max_reasoning_steps", func(e *AutonomousEnvelope) { e.MaxReasoningSteps = 59 }},
		{"max_replans", func(e *AutonomousEnvelope) { e.MaxReplans = 2 }},
		{"repeat_state_limit", func(e *AutonomousEnvelope) { e.RepeatStateLimit = 1 }},
		{"authorized_account_ids", func(e *AutonomousEnvelope) { e.AuthorizedAccountIDs = []string{} }},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			e := baseTestEnvelope()
			tc.mut(&e)
			mr := build(e)
			if mr.PlanHash == r1.PlanHash {
				t.Fatalf("mutating %s failed to change 1.3 plan_hash", tc.name)
			}
		})
	}
}

func TestSchemaVersionEnvelopePairingValidation(t *testing.T) {
	t.Parallel()

	tgt, sc := baseTestTargetAndScope()
	env := baseTestEnvelope()

	// 1.2 + autonomous_envelope MUST fail closed.
	if _, err := BuildPlanHash(PlanSnapshot{
		SchemaVersion: SchemaVersionStatic,
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		Target:        tgt,
		Scope:         sc,
		Plan: PlanDetailSnapshot{
			ID:                 "33333333-3333-4333-8333-333333333333",
			Version:            1,
			Module:             "automation",
			ScanMode:           "functional",
			Tools:              []string{"playwright"},
			Parameters:         map[string]any{},
			AutonomousEnvelope: &env,
		},
	}, nil); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("1.2 with envelope err = %v, want ErrInvalidSnapshot", err)
	}

	// 1.3 without autonomous_envelope MUST fail closed.
	if _, err := BuildPlanHash(PlanSnapshot{
		SchemaVersion: SchemaVersionAutonomous,
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		Target:        tgt,
		Scope:         sc,
		Plan: PlanDetailSnapshot{
			ID:         "33333333-3333-4333-8333-333333333333",
			Version:    1,
			Module:     "automation",
			ScanMode:   "functional",
			Tools:      []string{"playwright"},
			Parameters: map[string]any{},
		},
	}, nil); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("1.3 without envelope err = %v, want ErrInvalidSnapshot", err)
	}

	// Unsupported schema_version MUST fail.
	if _, err := BuildPlanHash(PlanSnapshot{
		SchemaVersion: "1.4",
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		Target:        tgt,
		Scope:         sc,
		Plan: PlanDetailSnapshot{
			ID:       "33333333-3333-4333-8333-333333333333",
			Version:  1,
			Module:   "automation",
			ScanMode: "functional",
			Tools:    []string{"playwright"},
		},
	}, nil); err == nil {
		t.Fatal("expected unsupported schema_version=1.4 to fail")
	}

	// Structural bounds on NormalizeAndValidateEnvelope.
	invalidEnvs := []struct {
		name string
		mut  func(*AutonomousEnvelope)
	}{
		{"invalid_mode", func(e *AutonomousEnvelope) { e.Mode = "autonomous_yolo" }},
		{"invalid_mutation_policy", func(e *AutonomousEnvelope) { e.MutationPolicy = "unbounded" }},
		{"read_only_with_post", func(e *AutonomousEnvelope) {
			e.MutationPolicy = MutationPolicyReadOnly
			e.AllowedMethods = []string{"GET", "POST"}
		}},
		{"empty_hosts", func(e *AutonomousEnvelope) { e.AllowedHosts = nil }},
		{"host_with_path", func(e *AutonomousEnvelope) { e.AllowedHosts = []string{"staging.example.test/api"} }},
		{"empty_include_paths", func(e *AutonomousEnvelope) { e.IncludePaths = nil }},
		{"empty_methods", func(e *AutonomousEnvelope) { e.AllowedMethods = nil }},
		{"zero_max_pages", func(e *AutonomousEnvelope) { e.MaxPages = 0 }},
		{"zero_reasoning_steps", func(e *AutonomousEnvelope) { e.MaxReasoningSteps = 0 }},
		{"negative_replans", func(e *AutonomousEnvelope) { e.MaxReplans = -1 }},
		{"zero_repeat_limit", func(e *AutonomousEnvelope) { e.RepeatStateLimit = 0 }},
		{"bad_account_uuid", func(e *AutonomousEnvelope) { e.AuthorizedAccountIDs = []string{"not-a-uuid"} }},
	}
	for _, tc := range invalidEnvs {
		t.Run(tc.name, func(t *testing.T) {
			e := baseTestEnvelope()
			tc.mut(&e)
			if _, err := NormalizeAndValidateEnvelope(e); !errors.Is(err, ErrInvalidEnvelope) {
				t.Fatalf("%s err = %v, want ErrInvalidEnvelope", tc.name, err)
			}
		})
	}
}

func TestEnvelopeScopeSubsetAndAntiExpansion(t *testing.T) {
	t.Parallel()

	_, sc := baseTestTargetAndScope()
	approved := baseTestEnvelope()

	if err := ValidateEnvelopeWithinScope(approved, sc); err != nil {
		t.Fatalf("valid subset envelope rejected: %v", err)
	}

	// Narrowing during replan MUST succeed.
	narrowed := baseTestEnvelope()
	narrowed.Mode = EnvelopeModeTesting
	narrowed.IncludePaths = []string{"/checkout/*"}
	narrowed.ExcludePaths = []string{"/logout", "/admin/*", "/billing/*"}
	narrowed.AllowedMethods = []string{"GET"}
	narrowed.MaxPages = 20
	narrowed.MaxReasoningSteps = 50
	narrowed.MaxReplans = 2
	narrowed.RepeatStateLimit = 1
	narrowed.AuthorizedAccountIDs = []string{}
	if err := CheckEnvelopeExpansion(approved, narrowed); err != nil {
		t.Fatalf("narrowed candidate rejected: %v", err)
	}

	// Scope containment rejections (409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL).
	scopeViolations := []struct {
		name string
		mut  func(*AutonomousEnvelope)
	}{
		{"host_outside_scope", func(e *AutonomousEnvelope) { e.AllowedHosts = []string{"evil.example.net"} }},
		{"dropped_scope_exclude", func(e *AutonomousEnvelope) { e.ExcludePaths = []string{"/logout"} }},
		{"method_outside_scope", func(e *AutonomousEnvelope) { e.AllowedMethods = []string{"GET", "DELETE"} }},
	}
	for _, tc := range scopeViolations {
		t.Run("scope_"+tc.name, func(t *testing.T) {
			e := baseTestEnvelope()
			tc.mut(&e)
			if err := ValidateEnvelopeWithinScope(e, sc); !errors.Is(err, ErrEnvelopeExpansionRequiresApproval) {
				t.Fatalf("%s err = %v, want ErrEnvelopeExpansionRequiresApproval", tc.name, err)
			}
		})
	}

	// Replan anti-expansion rejections against approved envelope.
	expansions := []struct {
		name string
		base func() AutonomousEnvelope
		cand func(*AutonomousEnvelope)
	}{
		{"elevate_mode_discovery_to_hybrid", func() AutonomousEnvelope {
			e := baseTestEnvelope()
			e.Mode = EnvelopeModeDiscovery
			return e
		}, func(c *AutonomousEnvelope) { c.Mode = EnvelopeModeHybrid }},
		{"elevate_mutation_readonly_to_form", func() AutonomousEnvelope {
			e := baseTestEnvelope()
			e.AllowedMethods = []string{"GET"}
			e.MutationPolicy = MutationPolicyReadOnly
			return e
		}, func(c *AutonomousEnvelope) { c.MutationPolicy = MutationPolicyFormTestBounded }},
		{"add_host", baseTestEnvelope, func(c *AutonomousEnvelope) {
			c.AllowedHosts = []string{"staging.example.test", "api.staging.example.test"}
		}},
		{"widen_include_path", func() AutonomousEnvelope {
			e := baseTestEnvelope()
			e.IncludePaths = []string{"/shop/*"}
			return e
		}, func(c *AutonomousEnvelope) { c.IncludePaths = []string{"/*"} }},
		{"drop_exclude_path", baseTestEnvelope, func(c *AutonomousEnvelope) { c.ExcludePaths = []string{"/logout"} }},
		{"add_method", func() AutonomousEnvelope {
			e := baseTestEnvelope()
			e.AllowedMethods = []string{"GET"}
			return e
		}, func(c *AutonomousEnvelope) { c.AllowedMethods = []string{"GET", "POST"} }},
		{"increase_max_pages", baseTestEnvelope, func(c *AutonomousEnvelope) { c.MaxPages = 26 }},
		{"increase_max_reasoning_steps", baseTestEnvelope, func(c *AutonomousEnvelope) { c.MaxReasoningSteps = 61 }},
		{"increase_max_replans", baseTestEnvelope, func(c *AutonomousEnvelope) { c.MaxReplans = 4 }},
		{"increase_repeat_state_limit", baseTestEnvelope, func(c *AutonomousEnvelope) { c.RepeatStateLimit = 3 }},
		{"add_account_id", baseTestEnvelope, func(c *AutonomousEnvelope) {
			c.AuthorizedAccountIDs = append(c.AuthorizedAccountIDs, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
		}},
	}
	for _, tc := range expansions {
		t.Run("replan_"+tc.name, func(t *testing.T) {
			b := tc.base()
			c := tc.base()
			tc.cand(&c)
			if err := CheckEnvelopeExpansion(b, c); !errors.Is(err, ErrEnvelopeExpansionRequiresApproval) {
				t.Fatalf("%s err = %v, want ErrEnvelopeExpansionRequiresApproval", tc.name, err)
			}
		})
	}

	// Runtime per-action checks against envelope & scope.
	validAct := ActionEnvelopeCheck{
		TargetURL:        "https://staging.example.test/products?page=2",
		Method:           "GET",
		AccountID:        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		CurrentPages:     10,
		ReasoningStep:    15,
		ReplanCount:      1,
		RepeatStateCount: 1,
	}
	if err := ValidateActionWithinEnvelope(approved, sc, validAct); err != nil {
		t.Fatalf("valid action rejected: %v", err)
	}

	actionDenials := []struct {
		name string
		env  func() AutonomousEnvelope
		mut  func(*ActionEnvelopeCheck)
	}{
		{"host_expansion", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.TargetURL = "https://evil.test/login" }},
		{"excluded_path", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.TargetURL = "https://staging.example.test/admin/users" }},
		{"disallowed_method", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.Method = "DELETE" }},
		{"mutating_under_readonly", func() AutonomousEnvelope {
			e := baseTestEnvelope()
			e.AllowedMethods = []string{"GET"}
			e.MutationPolicy = MutationPolicyReadOnly
			return e
		}, func(a *ActionEnvelopeCheck) { a.IsMutating = true }},
		{"unauthorized_account", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.AccountID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" }},
		{"max_pages_exceeded", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.CurrentPages = 26 }},
		{"max_reasoning_steps_exceeded", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.ReasoningStep = 61 }},
		{"max_replans_exceeded", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.ReplanCount = 4 }},
		{"repeat_state_limit_exceeded", baseTestEnvelope, func(a *ActionEnvelopeCheck) { a.RepeatStateCount = 3 }},
	}
	for _, tc := range actionDenials {
		t.Run("action_"+tc.name, func(t *testing.T) {
			a := validAct
			tc.mut(&a)
			if err := ValidateActionWithinEnvelope(tc.env(), sc, a); !errors.Is(err, ErrEnvelopeExpansionRequiresApproval) {
				t.Fatalf("%s err = %v, want ErrEnvelopeExpansionRequiresApproval", tc.name, err)
			}
		})
	}
}
