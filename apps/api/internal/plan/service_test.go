package plan

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

type stubAuditRecorder struct{}

func (stubAuditRecorder) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, nil
}

func TestConstructorsRejectNilDependencies(t *testing.T) {
	if _, err := NewRepository(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewRepository(nil) err = %v, want ErrNilDB", err)
	}
	repo := &Repository{}
	tRepo := &target.Repository{}
	sRepo := &scope.Repository{}

	if _, err := NewService(nil, repo, tRepo, sRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewService(nil db) err = %v, want ErrNilDB", err)
	}
	if _, err := NewService(&sql.DB{}, nil, tRepo, sRepo, stubAuditRecorder{}); err == nil {
		t.Fatal("NewService(nil repo) expected error")
	}
	if _, err := NewService(&sql.DB{}, repo, nil, sRepo, stubAuditRecorder{}); !errors.Is(err, ErrNilTargetRepository) {
		t.Fatalf("NewService(nil targetRepo) err = %v, want ErrNilTargetRepository", err)
	}
	if _, err := NewService(&sql.DB{}, repo, tRepo, nil, stubAuditRecorder{}); !errors.Is(err, ErrNilScopeRepository) {
		t.Fatalf("NewService(nil scopeRepo) err = %v, want ErrNilScopeRepository", err)
	}
	if _, err := NewService(&sql.DB{}, repo, tRepo, sRepo, nil); !errors.Is(err, ErrNilAuditService) {
		t.Fatalf("NewService(nil audit) err = %v, want ErrNilAuditService", err)
	}
}

func TestNormalizeCreateInputValidationMatrix(t *testing.T) {
	targetID := "33333333-3333-4333-8333-333333333333"
	caseID := "44444444-4444-4444-8444-444444444444"

	// Valid automation plan defaults scan_mode=functional and tools=["playwright"].
	auto, err := NormalizeCreateInput(CreateInput{
		TargetID:    targetID,
		Title:       "  Login & Checkout Suite  ",
		Module:      ModuleAutomation,
		TestCaseIDs: []string{caseID, caseID},
	})
	if err != nil {
		t.Fatalf("valid automation create failed: %v", err)
	}
	if auto.ScanMode != ScanModeFunctional || len(auto.Tools) != 1 || auto.Tools[0] != "playwright" {
		t.Fatalf("unexpected automation defaults: %+v", auto)
	}
	if len(auto.TestCaseIDs) != 1 {
		t.Fatalf("expected deduplicated test_case_ids len=1, got %d", len(auto.TestCaseIDs))
	}

	// Reject incompatible module/scan_mode.
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID: targetID,
		Title:    "Mismatch",
		Module:   ModuleSecurity,
		ScanMode: ScanModeFunctional,
		Tools:    []string{"zap"},
	}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("mismatched scan_mode err = %v, want ErrPolicyRejected", err)
	}

	// Reject disallowed tool for module.
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID: targetID,
		Title:    "Bad Tool",
		Module:   ModuleSecurity,
		ScanMode: ScanModePassive,
		Tools:    []string{"playwright"},
	}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("disallowed tool err = %v, want ErrPolicyRejected", err)
	}

	// Reject out-of-range timeout_seconds.
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID:   targetID,
		Title:      "Bad Timeout",
		Module:     ModuleAutomation,
		Parameters: map[string]any{"timeout_seconds": 10},
	}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("timeout < 30 err = %v, want ErrPolicyRejected", err)
	}

	// Reject attaching test_case_ids to security module.
	if _, err := NormalizeCreateInput(CreateInput{
		TargetID:    targetID,
		Title:       "Security + TestCases",
		Module:      ModuleSecurity,
		ScanMode:    ScanModePassive,
		Tools:       []string{"zap"},
		TestCaseIDs: []string{caseID},
	}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("test_case_ids on security module err = %v, want ErrPolicyRejected", err)
	}
}

func TestBuildCanonicalSnapshotKeyOrderAndNoSecretLeak(t *testing.T) {
	webURL := "https://staging.example.test"
	tgt := target.Target{
		ID:                  "tgt-1",
		ProjectID:           "proj-1",
		TargetType:          target.TypeWebURL,
		Name:                "Staging Web",
		WebURL:              &webURL,
		AuthorizationStatus: target.AuthStatusDeclaredAuthorized,
		AuthConfigEncrypted: []byte("super-secret-ciphertext"),
		HasAuthConfig:       true,
		PrivateLabEndpoints: []ssrf.LabEndpoint{},
	}
	sc := scope.Scope{
		TargetID:            "tgt-1",
		AllowedHosts:        []string{"staging.example.test"},
		IncludePaths:        []string{"/*"},
		ExcludePaths:        []string{},
		AllowedMethods:      []string{"GET", "POST"},
		AllowActiveScan:     false,
		MaxRequestsPerSec:   10,
		MaxCrawlDepth:       3,
		RepoMaxSizeMB:       100,
		RepoMaxExtractedMB:  250,
		RepoMaxFileCount:    15000,
		RepoMaxSingleFileKB: 2048,
		RepoExcludeGlobs:    []string{},
		PrivacyLevel:        scope.PrivacyStandard,
		AllowAutoRegister:   false,
		ConsentPolicy:       scope.ConsentRejectAll,
	}

	r1, _, err := BuildCanonicalSnapshot(
		"proj-1", "plan-1", 1, ModuleSecurity, ScanModePassive,
		[]string{"zap", "nuclei"},
		map[string]any{"zap_policy": "baseline", "timeout_seconds": 600, "nested": map[string]any{"b": 2, "a": 1}},
		tgt, sc, nil,
	)
	if err != nil {
		t.Fatalf("BuildCanonicalSnapshot 1: %v", err)
	}

	r2, _, err := BuildCanonicalSnapshot(
		"proj-1", "plan-1", 1, ModuleSecurity, ScanModePassive,
		[]string{"zap", "nuclei"},
		map[string]any{"nested": map[string]any{"a": 1.0, "b": 2}, "timeout_seconds": 600.0, "zap_policy": "baseline"},
		tgt, sc, []planhash.TestCaseSnapshot{},
	)
	if err != nil {
		t.Fatalf("BuildCanonicalSnapshot 2: %v", err)
	}

	if r1.PlanHash != r2.PlanHash {
		t.Fatalf("expected identical hash across key reordering, got %s vs %s", r1.PlanHash, r2.PlanHash)
	}
	if string(r1.CanonicalSnapshot) != string(r2.CanonicalSnapshot) {
		t.Fatalf("expected byte-identical canonical snapshot")
	}

	// Verify changing timeout alters hash.
	r3, _, err := BuildCanonicalSnapshot(
		"proj-1", "plan-1", 1, ModuleSecurity, ScanModePassive,
		[]string{"zap", "nuclei"},
		map[string]any{"zap_policy": "baseline", "timeout_seconds": 900, "nested": map[string]any{"b": 2, "a": 1}},
		tgt, sc, nil,
	)
	if err != nil {
		t.Fatalf("BuildCanonicalSnapshot 3: %v", err)
	}
	if r3.PlanHash == r1.PlanHash {
		t.Fatal("expected different plan_hash when parameters change")
	}
}

func TestExtractAutonomousEnvelopeAndBuildCanonicalSnapshot13(t *testing.T) {
	webURL := "https://staging.example.test"
	tgt := target.Target{
		ID:                  "tgt-1",
		ProjectID:           "proj-1",
		TargetType:          target.TypeWebURL,
		Name:                "Staging Web",
		WebURL:              &webURL,
		AuthorizationStatus: target.AuthStatusDeclaredAuthorized,
		HasAuthConfig:       true,
		PrivateLabEndpoints: []ssrf.LabEndpoint{},
	}
	sc := scope.Scope{
		TargetID:            "tgt-1",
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
		RepoExcludeGlobs:    []string{},
		PrivacyLevel:        scope.PrivacyStandard,
		AllowAutoRegister:   false,
		ConsentPolicy:       scope.ConsentRejectAll,
	}

	// Absent envelope selects schema_version 1.2 without autonomous_envelope.
	staticRes, staticSnap, err := BuildCanonicalSnapshot(
		"proj-1", "plan-1", 1, ModuleAutomation, ScanModeFunctional,
		[]string{"playwright"}, map[string]any{"timeout_seconds": 600}, tgt, sc, nil,
	)
	if err != nil {
		t.Fatalf("static BuildCanonicalSnapshot: %v", err)
	}
	if staticSnap.SchemaVersion != planhash.SchemaVersionStatic || staticSnap.Plan.AutonomousEnvelope != nil {
		t.Fatalf("expected schema 1.2 with nil envelope, got %q %+v", staticSnap.SchemaVersion, staticSnap.Plan.AutonomousEnvelope)
	}

	// Unknown field rejection (DisallowUnknownFields).
	_, _, err = ExtractAutonomousEnvelope(ModuleAutomation, map[string]any{
		"autonomous_envelope": map[string]any{
			"mode":                   "autonomous_hybrid",
			"allowed_hosts":          []string{"staging.example.test"},
			"include_paths":          []string{"/*"},
			"exclude_paths":          []string{"/logout"},
			"allowed_methods":        []string{"GET"},
			"mutation_policy":        "read_only",
			"max_pages":              10,
			"max_reasoning_steps":    20,
			"max_replans":            1,
			"repeat_state_limit":     2,
			"authorized_account_ids": []string{},
			"rogue_field":            true,
		},
	})
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation on unknown field, got %v", err)
	}

	// Module pairing enforcement.
	validRawEnv := map[string]any{
		"mode":                   "autonomous_hybrid",
		"allowed_hosts":          []string{"STAGING.EXAMPLE.TEST"},
		"include_paths":          []string{"/*"},
		"exclude_paths":          []string{"/logout"},
		"allowed_methods":        []string{"post", "GET"},
		"mutation_policy":        "form_test_bounded",
		"max_pages":              20,
		"max_reasoning_steps":    50,
		"max_replans":            2,
		"repeat_state_limit":     2,
		"authorized_account_ids": []string{},
	}
	if _, _, err := ExtractAutonomousEnvelope(ModuleSecurity, map[string]any{"autonomous_envelope": validRawEnv}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("security module envelope err = %v, want ErrPolicyRejected", err)
	}
	if _, _, err := ExtractAutonomousEnvelope(ModuleExploration, map[string]any{"autonomous_envelope": validRawEnv}); !errors.Is(err, ErrPolicyRejected) {
		t.Fatalf("exploration module hybrid mode err = %v, want ErrPolicyRejected", err)
	}

	// Automation 1.3 builds deterministically and normalizes sets.
	res13, snap13, err := BuildCanonicalSnapshot(
		"proj-1", "plan-1", 1, ModuleAutomation, ScanModeFunctional,
		[]string{"playwright"}, map[string]any{"autonomous_envelope": validRawEnv, "timeout_seconds": 600}, tgt, sc, nil,
	)
	if err != nil {
		t.Fatalf("1.3 BuildCanonicalSnapshot: %v", err)
	}
	if snap13.SchemaVersion != planhash.SchemaVersionAutonomous || snap13.Plan.AutonomousEnvelope == nil {
		t.Fatalf("expected schema 1.3 with envelope, got %q %+v", snap13.SchemaVersion, snap13.Plan.AutonomousEnvelope)
	}
	if res13.PlanHash == staticRes.PlanHash {
		t.Fatal("1.3 hash MUST differ from 1.2 static hash")
	}

	// Out-of-scope envelope fails with ErrEnvelopeExpansionRequiresApproval.
	outOfScope := map[string]any{
		"mode":                   "autonomous_testing",
		"allowed_hosts":          []string{"evil.example.net"},
		"include_paths":          []string{"/*"},
		"exclude_paths":          []string{"/logout"},
		"allowed_methods":        []string{"GET"},
		"mutation_policy":        "read_only",
		"max_pages":              10,
		"max_reasoning_steps":    20,
		"max_replans":            1,
		"repeat_state_limit":     2,
		"authorized_account_ids": []string{},
	}
	if _, _, err := BuildCanonicalSnapshot(
		"proj-1", "plan-1", 1, ModuleAutomation, ScanModeFunctional,
		[]string{"playwright"}, map[string]any{"autonomous_envelope": outOfScope}, tgt, sc, nil,
	); !errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval) {
		t.Fatalf("out-of-scope 1.3 err = %v, want ErrEnvelopeExpansionRequiresApproval", err)
	}
}
