package secassessment

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
)

func baseLabSnapshot() planhash.PlanSnapshot {
	return planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersion,
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		Target: planhash.TargetSnapshot{
			ID:                  "22222222-2222-4222-8222-222222222222",
			TargetType:          "web",
			CanonicalURL:        "http://dummy-shop.lab:3000/",
			IsPrivateLab:        true,
			PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "172.29.0.69", Port: 3000}},
			AuthorizationStatus: "verified",
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:      []string{"dummy-shop.lab:3000"},
			IncludePaths:      []string{"/*"},
			ExcludePaths:      []string{"/admin/*"},
			AllowedMethods:    []string{"GET", "HEAD", "POST"},
			AllowActiveScan:   true,
			MaxRequestsPerSec: 15,
			MaxCrawlDepth:     2,
		},
	}
}

func basePolicyReq(mode AssessmentMode, env EnvironmentClass, snap planhash.PlanSnapshot) PolicyRequest {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	return PolicyRequest{
		Mode:                       mode,
		Environment:                env,
		PlanHash:                   strings.Repeat("a", 64),
		ApprovalID:                 "33333333-3333-4333-8333-333333333333",
		ApprovalExpiresAt:          now.Add(time.Hour),
		Now:                        now,
		Snapshot:                   snap,
		CleanupRequired:            mode == ModeDeepExploitation,
		EvidenceCollectionRequired: true,
	}
}

type fakeDiscoveryAgent struct {
	candidates []AssessmentFinding
}

func (f fakeDiscoveryAgent) DiscoverCandidates(_ context.Context, _ AttackSurface, _ []ToolDescriptor) ([]AssessmentFinding, error) {
	return f.candidates, nil
}

type fakeExecutor struct {
	outcomes   map[string]ProcedureOutcome
	cleanupCnt atomic.Int32
	blockCtx   bool
}

func (f *fakeExecutor) ExecuteProcedure(ctx context.Context, proc VerificationProcedure, egress EgressPolicyConfig) (ProcedureOutcome, error) {
	if !egress.ProxyOnly || egress.DirectAllowed {
		return ProcedureOutcome{}, errors.New("egress isolation violated")
	}
	if f.blockCtx {
		<-ctx.Done()
		return ProcedureOutcome{}, ctx.Err()
	}
	if out, ok := f.outcomes[proc.CandidateID]; ok {
		out.ProcedureID = proc.ID
		return out, nil
	}
	return ProcedureOutcome{ProcedureID: proc.ID, Executed: true, Reproduced: false}, nil
}

func (f *fakeExecutor) Cleanup(_ context.Context, _ string) error {
	f.cleanupCnt.Add(1)
	return nil
}

func TestPolicyEnforcementAndUnauthorizedRejection(t *testing.T) {
	t.Parallel()
	labSnap := baseLabSnapshot()

	// Production target MUST reject DEEP_EXPLOITATION.
	prodSnap := labSnap
	prodSnap.Target.IsPrivateLab = false
	prodSnap.Target.PrivateLabEndpoints = nil
	prodSnap.Target.CanonicalURL = "https://example.com/"
	prodSnap.Scope.AllowedHosts = []string{"example.com"}
	if _, err := EvaluateAssessmentPolicy(basePolicyReq(ModeDeepExploitation, EnvProduction, prodSnap)); !errors.Is(err, ErrDeepModeForbidden) {
		t.Fatalf("expected ErrDeepModeForbidden on production target, got %v", err)
	}

	// Production target allows SAFE_VALIDATION without mutating methods.
	safeProd := prodSnap
	safeProd.Scope.AllowedMethods = []string{"GET", "HEAD"}
	safeProd.Scope.AllowActiveScan = false
	dec, err := EvaluateAssessmentPolicy(basePolicyReq(ModeSafeValidation, EnvProduction, safeProd))
	if err != nil {
		t.Fatalf("SAFE_VALIDATION on verified prod failed: %v", err)
	}
	if !dec.ProxyOnly || !dec.CanaryOnly || dec.ActiveScanPermitted {
		t.Fatalf("unexpected SAFE_VALIDATION decision: %+v", dec)
	}

	// SAFE_VALIDATION rejects DELETE/PUT/PATCH.
	mutProd := safeProd
	mutProd.Scope.AllowedMethods = []string{"GET", "DELETE"}
	if _, err := EvaluateAssessmentPolicy(basePolicyReq(ModeSafeValidation, EnvProduction, mutProd)); !errors.Is(err, ErrDestructiveAction) {
		t.Fatalf("expected ErrDestructiveAction for DELETE, got %v", err)
	}

	// Unverified target authorization fails closed.
	unauthSnap := labSnap
	unauthSnap.Target.AuthorizationStatus = "pending"
	if _, err := EvaluateAssessmentPolicy(basePolicyReq(ModeSafeValidation, EnvIsolatedLab, unauthSnap)); !errors.Is(err, ErrUnauthorizedTarget) {
		t.Fatalf("expected ErrUnauthorizedTarget, got %v", err)
	}

	// Expired approval fails closed.
	expReq := basePolicyReq(ModeSafeValidation, EnvIsolatedLab, labSnap)
	expReq.ApprovalExpiresAt = expReq.Now.Add(-time.Minute)
	if _, err := EvaluateAssessmentPolicy(expReq); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("expected ErrApprovalInvalid for expired approval, got %v", err)
	}

	// Invalid plan_hash fails closed.
	badHash := basePolicyReq(ModeSafeValidation, EnvIsolatedLab, labSnap)
	badHash.PlanHash = "not-a-sha256"
	if _, err := EvaluateAssessmentPolicy(badHash); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("expected ErrApprovalInvalid for bad plan_hash, got %v", err)
	}

	// SSRF metadata endpoint rejected.
	ssrfSnap := labSnap
	ssrfSnap.Target.IsPrivateLab = false
	ssrfSnap.Target.PrivateLabEndpoints = nil
	ssrfSnap.Target.CanonicalURL = "http://169.254.169.254/latest/meta-data/"
	ssrfSnap.Scope.AllowedHosts = []string{"169.254.169.254"}
	if _, err := EvaluateAssessmentPolicy(basePolicyReq(ModeSafeValidation, EnvProduction, ssrfSnap)); !errors.Is(err, ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for metadata SSRF target, got %v", err)
	}

	// DEEP_EXPLOITATION requires cleanup and evidence collection.
	noCleanup := basePolicyReq(ModeDeepExploitation, EnvIsolatedLab, labSnap)
	noCleanup.CleanupRequired = false
	if _, err := EvaluateAssessmentPolicy(noCleanup); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied without cleanup, got %v", err)
	}
}

func TestScopeValidationAndEgressIsolation(t *testing.T) {
	t.Parallel()
	snap := baseLabSnapshot()
	dec, err := EvaluateAssessmentPolicy(basePolicyReq(ModeDeepExploitation, EnvIsolatedLab, snap))
	if err != nil {
		t.Fatalf("EvaluateAssessmentPolicy: %v", err)
	}

	egress := BuildEgressPolicyConfig(dec, snap.Target.IsPrivateLab)
	if !egress.ProxyOnly || egress.DirectAllowed {
		t.Fatalf("egress must enforce proxy-only with no direct bypass: %+v", egress)
	}

	if err := ValidateTargetAction(dec, snap, "http://dummy-shop.lab:3000/dashboard", "GET"); err != nil {
		t.Fatalf("expected in-scope URL allowed, got %v", err)
	}
	if err := ValidateTargetAction(dec, snap, "http://evil.example.com/steal", "GET"); !errors.Is(err, ErrScopeViolation) {
		t.Fatalf("expected cross-origin host denied, got %v", err)
	}
	if err := ValidateTargetAction(dec, snap, "http://dummy-shop.lab:3000/admin/users", "GET"); !errors.Is(err, ErrScopeViolation) {
		t.Fatalf("expected excluded path denied, got %v", err)
	}
	if err := ValidateTargetAction(dec, snap, "http://dummy-shop.lab:3000/dashboard", "DELETE"); !errors.Is(err, ErrScopeViolation) {
		t.Fatalf("expected disallowed method denied, got %v", err)
	}
}

func TestTaxonomyRegistryCoversAll23DomainsAndIsExtensible(t *testing.T) {
	t.Parallel()
	reg := NewTaxonomyRegistry()
	cats := reg.List()
	if len(cats) < 23 {
		t.Fatalf("expected at least 23 baseline domains, got %d", len(cats))
	}
	required := []string{
		"web_app", "api", "network", "cloud", "container_infra", "os", "iam", "authz",
		"database", "mobile", "source_code", "supply_chain", "cicd", "crypto", "wireless",
		"dns_email", "iot_embedded", "active_directory", "malware_ransomware", "phishing_social",
		"misconfiguration", "logging_monitoring", "emerging_threats",
	}
	for _, id := range required {
		cat, ok := reg.Get(id)
		if !ok {
			t.Fatalf("missing required taxonomy domain %q", id)
		}
		if cat.CoverageStatus == CoverageSupported {
			t.Fatalf("domain %q must not falsely claim SUPPORTED in E7-T01 foundation", id)
		}
	}

	// Verify extensibility without changing core policy code.
	if err := reg.Register(TaxonomyCategory{
		ID:             "llm_prompt_security",
		Name:           "LLM & AI Application Security",
		CoverageStatus: CoveragePlanned,
		Frameworks:     []FrameworkReference{{Framework: FrameworkOWASPTop10, Code: "LLM01-LLM10"}},
	}); err != nil {
		t.Fatalf("Register custom category failed: %v", err)
	}
	if _, ok := reg.Get("llm_prompt_security"); !ok {
		t.Fatal("expected custom registered category to be readable")
	}
}

func TestToolSelectionAndArbitraryCommandRejection(t *testing.T) {
	t.Parallel()
	catalog := NewDefaultToolCatalog()

	safeSnap := baseLabSnapshot()
	safeSnap.Scope.AllowedMethods = []string{"GET", "HEAD"}
	safeSnap.Scope.AllowActiveScan = false
	safeDec, err := EvaluateAssessmentPolicy(basePolicyReq(ModeSafeValidation, EnvIsolatedLab, safeSnap))
	if err != nil {
		t.Fatalf("EvaluateAssessmentPolicy safe: %v", err)
	}

	// Auto-select for web target in SAFE_VALIDATION selects ZAP passive, rejects nuclei (active) & semgrep (repo).
	sel, err := catalog.SelectTools(ToolSelectionRequest{TargetType: "web", Policy: safeDec})
	if err != nil {
		t.Fatalf("SelectTools: %v", err)
	}
	if len(sel.Selected) != 1 || sel.Selected[0].ID != "zap" {
		t.Fatalf("expected only passive zap for safe web target, got %+v", sel.Selected)
	}

	// Unknown / shell tool MUST be rejected.
	if _, err := catalog.SelectTools(ToolSelectionRequest{TargetType: "web", Policy: safeDec, RequestedToolIDs: []string{"bash"}}); !errors.Is(err, ErrToolForbidden) {
		t.Fatalf("expected ErrToolForbidden for bash, got %v", err)
	}
	// Active tool MUST be rejected when SAFE_VALIDATION.
	if _, err := catalog.SelectTools(ToolSelectionRequest{TargetType: "web", Policy: safeDec, RequestedToolIDs: []string{"nuclei"}}); !errors.Is(err, ErrToolForbidden) {
		t.Fatalf("expected ErrToolForbidden for nuclei in SAFE_VALIDATION, got %v", err)
	}

	// Arbitrary AI-generated shell command MUST be rejected at execution time.
	exec := &fakeExecutor{}
	eng := ControlledExploitationEngine{Executor: exec}
	badPlan := AssessmentPlan{
		PlanHash:   safeDec.PlanHash,
		Mode:       safeDec.Mode,
		Egress:     BuildEgressPolicyConfig(safeDec, true),
		AllowedIDs: []string{"zap"},
		MaxSteps:   5,
		Procedures: []VerificationProcedure{{
			ID:              "proc-bad",
			ToolID:          "zap",
			TargetURL:       "http://dummy-shop.lab:3000/",
			HTTPMethod:      "GET",
			RawShellCommand: "curl http://evil.invalid",
		}},
	}
	if _, _, err := eng.ExecutePlan(context.Background(), basePolicyReq(ModeSafeValidation, EnvIsolatedLab, safeSnap), badPlan); !errors.Is(err, ErrArbitraryCommand) {
		t.Fatalf("expected ErrArbitraryCommand, got %v", err)
	}
}

func TestFindingNormalizationRedactionAndEvidenceInvariant(t *testing.T) {
	t.Parallel()
	// CONFIRMED without evidence MUST fail closed.
	_, err := NormalizeAndVerifyFinding(AssessmentFinding{
		ProjectID:          "11111111-1111-4111-8111-111111111111",
		CategoryID:         "misconfiguration",
		ToolID:             "zap",
		RuleOrTemplateID:   "10021",
		Title:              "Missing Security Header",
		AffectedAsset:      "http://dummy-shop.lab:3000/dashboard",
		Severity:           securityfinding.SeverityLow,
		Confidence:         securityfinding.ConfidenceConfirmed,
		VerificationStatus: VerificationConfirmed,
	})
	if !errors.Is(err, ErrEvidenceRequired) {
		t.Fatalf("expected ErrEvidenceRequired when CONFIRMED lacks evidence, got %v", err)
	}

	// Secrets inside snippet/impact/description must be scrubbed using evidence.RedactText.
	f, err := NormalizeAndVerifyFinding(AssessmentFinding{
		ProjectID:          "11111111-1111-4111-8111-111111111111",
		ExecutionResultID:  "44444444-4444-4444-8444-444444444444",
		CategoryID:         "authz",
		TaxonomyRefs:       []FrameworkReference{{Framework: FrameworkMITRECWE, Code: "CWE-200"}, {Framework: FrameworkOWASPTop10, Code: "A05:2021"}},
		ToolID:             "zap",
		RuleOrTemplateID:   "10021",
		Title:              "Sensitive Header Reflection",
		AffectedAsset:      "http://dummy-shop.lab:3000/profile?token=supersecretvalue123",
		HTTPMethod:         "GET",
		Severity:           securityfinding.SeverityMedium,
		Confidence:         securityfinding.ConfidenceConfirmed,
		EvidenceRefs:       []string{"ev-001"},
		EvidenceSnippet:    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sigxyz\nCookie: sid=rawcookie999",
		DemonstratedImpact: "Session token exposed in diagnostic header",
		Remediation:        "Strip sensitive headers before returning responses.",
		VerificationStatus: VerificationConfirmed,
	})
	if err != nil {
		t.Fatalf("NormalizeAndVerifyFinding valid: %v", err)
	}
	if strings.Contains(f.EvidenceSnippet, "rawcookie999") || strings.Contains(f.EvidenceSnippet, "eyJhbGciOiJIUzI1NiJ9") || strings.Contains(f.AffectedAsset, "supersecretvalue123") {
		t.Fatalf("secret leaked after redaction: asset=%q snippet=%q", f.AffectedAsset, f.EvidenceSnippet)
	}

	// Bridge to existing securityfinding.CreateInput works cleanly.
	secIn, err := ToSecurityFindingInput(f)
	if err != nil {
		t.Fatalf("ToSecurityFindingInput: %v", err)
	}
	if secIn.ToolSource != "zap" || secIn.CWEID == nil || *secIn.CWEID != "CWE-200" {
		t.Fatalf("unexpected bridged securityfinding input: %+v", secIn)
	}
}

func TestFullSixAgentPipelineAndCancellationCleanup(t *testing.T) {
	t.Parallel()
	snap := baseLabSnapshot()
	req := basePolicyReq(ModeDeepExploitation, EnvIsolatedLab, snap)

	var auditCount atomic.Int32
	exec := &fakeExecutor{
		outcomes: map[string]ProcedureOutcome{
			"c1": {
				Executed:           true,
				Reproduced:         true,
				EvidenceRefs:       []string{"ev-trace-1"},
				EvidenceSnippet:    "password=TopSecretValue!2026 observed in test fixture response",
				DemonstratedImpact: "Verified header misconfiguration on isolated lab endpoint",
			},
			"c2": {
				Executed:   true,
				Reproduced: true, // Intentionally missing EvidenceRefs -> must NOT become CONFIRMED!
			},
			"c3": {
				Executed:      false,
				Blocked:       true,
				BlockedReason: "CAPTCHA_BARRIER",
			},
		},
	}

	authReason := "CAPTCHA_BARRIER"
	pipeline := AssessmentPipeline{
		Taxonomy: NewTaxonomyRegistry(),
		Tools:    NewDefaultToolCatalog(),
		Recon:    InventoryReconAgent{},
		Discovery: fakeDiscoveryAgent{candidates: []AssessmentFinding{
			{ID: "c1", ProjectID: snap.ProjectID, CategoryID: "misconfiguration", ToolID: "zap", RuleOrTemplateID: "10035", Title: "Missing HSTS", AffectedAsset: "http://dummy-shop.lab:3000/dashboard", HTTPMethod: "GET", Severity: securityfinding.SeverityLow, Confidence: securityfinding.ConfidenceMedium, VerificationStatus: VerificationPotential},
			{ID: "c2", ProjectID: snap.ProjectID, CategoryID: "web_app", ToolID: "nuclei", RuleOrTemplateID: "tmpl-01", Title: "Unverified Claim", AffectedAsset: "http://dummy-shop.lab:3000/profile", HTTPMethod: "GET", Severity: securityfinding.SeverityMedium, Confidence: securityfinding.ConfidenceMedium, VerificationStatus: VerificationPotential},
			{ID: "c3", ProjectID: snap.ProjectID, CategoryID: "authz", ToolID: "zap", RuleOrTemplateID: "10105", Title: "Barriered Login Flow", AffectedAsset: "http://dummy-shop.lab:3000/login", HTTPMethod: "GET", Severity: securityfinding.SeverityInformational, Confidence: securityfinding.ConfidenceLow, VerificationStatus: VerificationPotential},
			// Duplicate of c1 must be deduplicated by reporting engine.
			{ID: "c1", ProjectID: snap.ProjectID, CategoryID: "misconfiguration", ToolID: "zap", RuleOrTemplateID: "10035", Title: "Missing HSTS", AffectedAsset: "http://dummy-shop.lab:3000/dashboard", HTTPMethod: "GET", Severity: securityfinding.SeverityLow, Confidence: securityfinding.ConfidenceMedium, VerificationStatus: VerificationPotential},
		}},
		Planner: ConstrainedAttackPlanner{Taxonomy: NewTaxonomyRegistry(), Tools: NewDefaultToolCatalog()},
		Engine: ControlledExploitationEngine{
			Executor: exec,
			Audit: func(_ context.Context, _ auditlog.EntryInput) error {
				auditCount.Add(1)
				return nil
			},
		},
		Analyst:  EvidenceGatedAnalyst{},
		Reporter: SecurityReportingEngine{Taxonomy: NewTaxonomyRegistry()},
	}

	report, err := pipeline.Run(context.Background(), PipelineInput{
		PolicyRequest:    req,
		RequestedToolIDs: []string{"zap", "nuclei"},
		DiscoveredPages: []exploration.DiscoveredPage{
			{ID: "p1", CanonicalURL: "http://dummy-shop.lab:3000/", AuthContext: "public", ScopeStatus: "IN_SCOPE"},
			{ID: "p2", CanonicalURL: "http://dummy-shop.lab:3000/dashboard", AuthContext: "auth:qa_demo", ScopeStatus: "IN_SCOPE"},
			{ID: "p3", CanonicalURL: "http://dummy-shop.lab:3000/login", AuthContext: "public", ScopeStatus: "IN_SCOPE"},
			{ID: "p4", CanonicalURL: "http://evil.external/", AuthContext: "public", ScopeStatus: "OUT_OF_SCOPE"},
		},
		DiscoveredElements: []exploration.InteractiveElement{
			{PageID: "p3", ElementType: "password", ScopeStatus: "IN_SCOPE", DispositionReasonCode: &authReason},
		},
		MaxSteps: 10,
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("pipeline.Run: %v", err)
	}
	if !report.CleanupExecuted || exec.cleanupCnt.Load() != 1 {
		t.Fatalf("expected automatic cleanup in DEEP_EXPLOITATION, got %v/%d", report.CleanupExecuted, exec.cleanupCnt.Load())
	}
	if auditCount.Load() < 6 {
		t.Fatalf("expected audit events emitted per procedure, got %d", auditCount.Load())
	}
	if report.DuplicatesDropped != 1 || len(report.Findings) != 3 {
		t.Fatalf("expected 3 deduped findings and 1 duplicate dropped, got %d/%d", len(report.Findings), report.DuplicatesDropped)
	}
	if report.StatusCounts[VerificationConfirmed] != 1 || report.StatusCounts[VerificationPotential] != 1 || report.StatusCounts[VerificationBlocked] != 1 {
		t.Fatalf("unexpected verification status counts: %+v", report.StatusCounts)
	}
	if report.AttackSurface.OutOfScopeSkipped != 1 || len(report.AttackSurface.AuthEndpoints) != 1 || len(report.AttackSurface.DetectedAuthBarrier) != 1 {
		t.Fatalf("unexpected attack surface from E6 inventory: %+v", report.AttackSurface)
	}
	if strings.Contains(report.Findings[0].EvidenceSnippet, "TopSecretValue!2026") {
		t.Fatalf("password leaked in final report: %q", report.Findings[0].EvidenceSnippet)
	}

	// Cancellation & timeout must still trigger cleanup in DEEP_EXPLOITATION.
	cancelExec := &fakeExecutor{blockCtx: true}
	pipeline.Engine.Executor = cancelExec
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := pipeline.Run(ctx, PipelineInput{
		PolicyRequest:    req,
		RequestedToolIDs: []string{"zap", "nuclei"},
		Timeout:          50 * time.Millisecond,
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if cancelExec.cleanupCnt.Load() != 1 {
		t.Fatalf("expected cleanup executed even on timeout, got %d", cancelExec.cleanupCnt.Load())
	}
}
