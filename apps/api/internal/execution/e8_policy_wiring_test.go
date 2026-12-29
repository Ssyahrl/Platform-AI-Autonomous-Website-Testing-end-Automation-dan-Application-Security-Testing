package execution_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
)

func TestBuildJobSpec_BlocksForbiddenInternalAndDBTargetsForSecurity(t *testing.T) {
	t.Parallel()
	badTargets := []struct {
		name string
		url  string
		host string
	}{
		{"metadata_ipv4", "http://169.254.169.254/latest/meta-data/", "169.254.169.254"},
		{"metadata_gcp", "http://metadata.google.internal/computeMetadata/v1/", "metadata.google.internal"},
		{"postgres_dev_5433", "http://dummy-shop.lab:5433/", "dummy-shop.lab:5433"},
		{"postgres_5432", "http://dummy-shop.lab:5432/", "dummy-shop.lab:5432"},
		{"redis_6379", "http://dummy-shop.lab:6379/", "dummy-shop.lab:6379"},
		{"ollama_11434", "http://dummy-shop.lab:11434/api/tags", "dummy-shop.lab:11434"},
		{"docker_2375", "http://dummy-shop.lab:2375/version", "dummy-shop.lab:2375"},
		{"api_8090", "http://dummy-shop.lab:8090/healthz", "dummy-shop.lab:8090"},
	}

	for _, tc := range badTargets {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snap := planhash.PlanSnapshot{
				SchemaVersion: planhash.SchemaVersionStatic,
				ProjectID:     "11111111-1111-4111-8111-111111111111",
				Plan: planhash.PlanDetailSnapshot{
					ID:         "22222222-2222-4222-8222-222222222222",
					Version:    1,
					Module:     execution.ModuleSecurity,
					ScanMode:   plan.ScanModePassive,
					Tools:      []string{"zap"},
					Parameters: map[string]any{"scan_mode": plan.ScanModePassive},
				},
				Target: planhash.TargetSnapshot{
					ID:                  "33333333-3333-4333-8333-333333333333",
					TargetType:          "web_url",
					CanonicalURL:        tc.url,
					AuthorizationStatus: "declared_authorized",
					IsPrivateLab:        true,
					PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "172.29.0.70", Port: 3000}},
				},
				Scope: planhash.ScopeSnapshot{
					AllowedHosts:      []string{tc.host},
					IncludePaths:      []string{"/*"},
					AllowedMethods:    []string{"GET"},
					AllowActiveScan:   false,
					MaxRequestsPerSec: 5,
					MaxCrawlDepth:     2,
				},
			}
			_, err := execution.BuildJobSpec(execution.VerifiedExecutionContext{
				Job: execution.Job{
					ID:               "44444444-4444-4444-8444-444444444444",
					ProjectID:        "11111111-1111-4111-8111-111111111111",
					Module:           execution.ModuleSecurity,
					WorkerType:       execution.WorkerZAP,
					TimeoutSeconds:   120,
					VerifiedPlanHash: strings.Repeat("a", 64),
				},
				Snapshot: snap,
			}, execution.JobSpecBuildOptions{})
			if !errors.Is(err, execution.ErrScopeViolation) {
				t.Fatalf("expected ErrScopeViolation for %s (%s), got %v", tc.name, tc.url, err)
			}
		})
	}

	// Verify direct IsForbiddenInternalOrDBHostPort integration shared with builder.go & policy.go.
	for _, tc := range badTargets {
		if bad, rsn := secassessment.IsForbiddenInternalOrDBHostPort(tc.host); !bad {
			t.Fatalf("expected %s to be forbidden, got bad=false reason=%q", tc.host, rsn)
		}
	}
	if bad, rsn := secassessment.IsForbiddenInternalOrDBHostPort("dummy-shop.lab:3000"); bad {
		t.Fatalf("expected dummy-shop.lab:3000 allowed, got forbidden: %s", rsn)
	}
}

func TestAuthoritativePolicyHelpers_FailClosedWithoutDB(t *testing.T) {
	t.Parallel()
	lookup := execution.NewAuthoritativeApprovalLookup(nil, nil, func(_ string) (execution.DispatchTargetContext, secassessment.PolicyRequest, string, string, error) {
		return execution.DispatchTargetContext{ActorUserID: "u-1", ApprovalID: "a-1", ProjectID: "p-1"}, secassessment.PolicyRequest{}, "http://dummy-shop.lab:3000/", "GET", nil
	})
	if _, err := lookup("proc-1"); !errors.Is(err, secassessment.ErrApprovalInvalid) {
		t.Fatalf("expected ErrApprovalInvalid on nil DB, got %v", err)
	}

	verifier := execution.NewPolicyBoundToolVerifier(nil, nil, "u-1")
	if _, err := verifier(context.Background(), "a-1", execution.WorkerZAP); !errors.Is(err, secassessment.ErrApprovalInvalid) {
		t.Fatalf("expected ErrApprovalInvalid on nil DB verifier, got %v", err)
	}

	// Active scan command builder remains strictly fail-closed without allow_active_scan + is_private_lab.
	for _, wt := range []string{execution.WorkerZAP, execution.WorkerNuclei} {
		for _, spec := range []execution.JobSpec{
			{WorkerType: wt, Module: execution.ModuleSecurity, Parameters: map[string]any{"scan_mode": plan.ScanModeActive}},
			{WorkerType: wt, Module: execution.ModuleSecurity, Scope: execution.JobSpecScope{AllowActiveScan: true}, Parameters: map[string]any{"scan_mode": plan.ScanModePassive}},
		} {
			if _, err := execution.BuildWorkerCommand(spec); err == nil {
				t.Fatalf("expected BuildWorkerCommand to reject %s %+v", wt, spec)
			}
		}
	}

	// ZAP SAFE_ACTIVE routing selects distinct zap_active image key and enforces command/image compatibility.
	passiveSpec := execution.JobSpec{
		WorkerType: execution.WorkerZAP,
		Module:     execution.ModuleSecurity,
		Scope:      execution.JobSpecScope{AllowActiveScan: false},
		Parameters: map[string]any{"scan_mode": plan.ScanModePassive},
	}
	activeSpec := execution.JobSpec{
		WorkerType: execution.WorkerZAP,
		Module:     execution.ModuleSecurity,
		Target:     execution.JobSpecTarget{IsPrivateLab: true},
		Scope:      execution.JobSpecScope{AllowActiveScan: true},
		Parameters: map[string]any{"scan_mode": plan.ScanModeActive, "active_profile": "safe_active"},
	}
	if got := execution.ResolveWorkerImageKey(passiveSpec); got != execution.WorkerZAP {
		t.Fatalf("expected passive ZAP image key %q, got %q", execution.WorkerZAP, got)
	}
	if got := execution.ResolveWorkerImageKey(activeSpec); got != execution.WorkerZAPActiveImageKey {
		t.Fatalf("expected active ZAP image key %q, got %q", execution.WorkerZAPActiveImageKey, got)
	}
	passiveCmd, err := execution.BuildWorkerCommand(passiveSpec)
	if err != nil {
		t.Fatalf("passive ZAP BuildWorkerCommand: %v", err)
	}
	activeCmd, err := execution.BuildWorkerCommand(activeSpec)
	if err != nil {
		t.Fatalf("active ZAP BuildWorkerCommand: %v", err)
	}
	if err := execution.VerifyCommandImageCompatibility(execution.WorkerZAP, passiveCmd); err != nil {
		t.Fatalf("passive cmd/image mismatch: %v", err)
	}
	if err := execution.VerifyCommandImageCompatibility(execution.WorkerZAPActiveImageKey, activeCmd); err != nil {
		t.Fatalf("active cmd/image mismatch: %v", err)
	}
	if err := execution.VerifyCommandImageCompatibility(execution.WorkerZAP, activeCmd); err == nil {
		t.Fatal("expected passive ZAP image rejected for zap_safe_active_worker.py")
	}
	if err := execution.VerifyCommandImageCompatibility(execution.WorkerZAPActiveImageKey, passiveCmd); err == nil {
		t.Fatal("expected active ZAP image rejected for zap_passive_worker.py")
	}
	_ = time.Second
}
