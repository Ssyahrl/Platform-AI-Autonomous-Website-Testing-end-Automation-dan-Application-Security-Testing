package secassessment

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
)

// AuditEventSink receives structured security assessment events compatible with SENTRIQ's
// append-only hash-chain auditlog service.
type AuditEventSink func(ctx context.Context, entry auditlog.EntryInput) error

// AttackSurface summarizes discovered assets, entry points, and auth surfaces fed into planning.
type AttackSurface struct {
	TargetURL           string   `json:"target_url"`
	TargetType          string   `json:"target_type"`
	PublicEndpoints     []string `json:"public_endpoints"`
	AuthEndpoints       []string `json:"auth_endpoints"`
	FormEntryPoints     []string `json:"form_entry_points"`
	DetectedAuthBarrier []string `json:"detected_auth_barriers"`
	OutOfScopeSkipped   int      `json:"out_of_scope_skipped"`
	Technologies        []string `json:"technologies,omitempty"`
}

// 1. Reconnaissance Agent — consumes E6-T02b/E6-T02c inventory directly.
type ReconnaissanceAgent interface {
	MapAttackSurface(ctx context.Context, targetURL, targetType string, pages []exploration.DiscoveredPage, elements []exploration.InteractiveElement) (AttackSurface, error)
}

// InventoryReconAgent builds an AttackSurface strictly from real E6-T02b/c discovery records.
type InventoryReconAgent struct{}

func (InventoryReconAgent) MapAttackSurface(
	ctx context.Context,
	targetURL, targetType string,
	pages []exploration.DiscoveredPage,
	elements []exploration.InteractiveElement,
) (AttackSurface, error) {
	if err := ctx.Err(); err != nil {
		return AttackSurface{}, err
	}
	pubSet := make(map[string]struct{})
	authSet := make(map[string]struct{})
	formSet := make(map[string]struct{})
	barrierSet := make(map[string]struct{})
	outOfScope := 0

	pageURLByID := make(map[string]string, len(pages))
	for _, p := range pages {
		pageURLByID[p.ID] = p.CanonicalURL
		if p.ScopeStatus == "OUT_OF_SCOPE" {
			outOfScope++
			continue
		}
		if strings.HasPrefix(p.AuthContext, "auth:") {
			authSet[p.CanonicalURL] = struct{}{}
		} else {
			pubSet[p.CanonicalURL] = struct{}{}
		}
	}
	for _, el := range elements {
		if el.ScopeStatus == "OUT_OF_SCOPE" {
			outOfScope++
			continue
		}
		if el.ElementType == "form" || el.ElementType == "input" || el.ElementType == "password" {
			if pageURL, ok := pageURLByID[el.PageID]; ok && pageURL != "" {
				formSet[pageURL] = struct{}{}
			} else if el.PageID != "" {
				formSet[el.PageID] = struct{}{}
			}
		}
		if el.DispositionReasonCode != nil {
			rc := strings.ToUpper(strings.TrimSpace(*el.DispositionReasonCode))
			if strings.Contains(rc, "CAPTCHA") || strings.Contains(rc, "OTP") || strings.Contains(rc, "AUTH") || strings.Contains(rc, "MFA") {
				barrierSet[rc] = struct{}{}
			}
		}
	}

	return AttackSurface{
		TargetURL:           evidence.RedactText(strings.TrimSpace(targetURL)),
		TargetType:          strings.ToLower(strings.TrimSpace(targetType)),
		PublicEndpoints:     sortedKeys(pubSet),
		AuthEndpoints:       sortedKeys(authSet),
		FormEntryPoints:     sortedKeys(formSet),
		DetectedAuthBarrier: sortedKeys(barrierSet),
		OutOfScopeSkipped:   outOfScope,
	}, nil
}

// 2. Vulnerability Discovery Agent — emits unverified POTENTIAL candidates only.
type VulnerabilityDiscoveryAgent interface {
	DiscoverCandidates(ctx context.Context, surface AttackSurface, tools []ToolDescriptor) ([]AssessmentFinding, error)
}

// 3. AI Attack Planner — turns surface + candidates into a constrained, PlanHash-bound plan.
type VerificationProcedure struct {
	ID              string               `json:"id"`
	CandidateID     string               `json:"candidate_id"`
	CategoryID      string               `json:"category_id"`
	TaxonomyRefs    []FrameworkReference `json:"taxonomy_refs"`
	ToolID          string               `json:"tool_id"`
	TargetURL       string               `json:"target_url"`
	HTTPMethod      string               `json:"http_method"`
	Method          string               `json:"verification_method"`
	RawShellCommand string               `json:"raw_shell_command,omitempty"` // MUST always be empty; rejected if set.
}

type AssessmentPlan struct {
	PlanHash   string                  `json:"plan_hash"`
	Mode       AssessmentMode          `json:"mode"`
	Egress     EgressPolicyConfig      `json:"egress"`
	AllowedIDs []string                `json:"allowed_tool_ids"`
	Procedures []VerificationProcedure `json:"procedures"`
	MaxSteps   int                     `json:"max_steps"`
	Timeout    time.Duration           `json:"timeout"`
}

type AttackPlanner interface {
	BuildPlan(ctx context.Context, decision PolicyDecision, snap planhash.PlanSnapshot, surface AttackSurface, candidates []AssessmentFinding, selectedTools []ToolDescriptor, maxSteps int, timeout time.Duration) (AssessmentPlan, error)
}

// ConstrainedAttackPlanner enforces scope, tool allowlist, zero arbitrary commands, and step bounds.
type ConstrainedAttackPlanner struct {
	Taxonomy *TaxonomyRegistry
	Tools    *ToolCatalog
}

func (p ConstrainedAttackPlanner) BuildPlan(
	ctx context.Context,
	decision PolicyDecision,
	snap planhash.PlanSnapshot,
	_ AttackSurface,
	candidates []AssessmentFinding,
	selectedTools []ToolDescriptor,
	maxSteps int,
	timeout time.Duration,
) (AssessmentPlan, error) {
	if err := ctx.Err(); err != nil {
		return AssessmentPlan{}, err
	}
	if maxSteps <= 0 {
		maxSteps = 25
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	toolAllow := make(map[string]ToolDescriptor, len(selectedTools))
	allowedIDs := make([]string, 0, len(selectedTools))
	for _, t := range selectedTools {
		toolAllow[t.ID] = t
		allowedIDs = append(allowedIDs, t.ID)
	}
	sort.Strings(allowedIDs)

	planOut := AssessmentPlan{
		PlanHash:   decision.PlanHash,
		Mode:       decision.Mode,
		Egress:     BuildEgressPolicyConfig(decision, snap.Target.IsPrivateLab),
		AllowedIDs: allowedIDs,
		MaxSteps:   maxSteps,
		Timeout:    timeout,
	}

	for idx, c := range candidates {
		if len(planOut.Procedures) >= maxSteps {
			break
		}
		if _, ok := toolAllow[strings.ToLower(strings.TrimSpace(c.ToolID))]; !ok {
			return AssessmentPlan{}, fmt.Errorf("%w: candidate tool %q not in approved selected allowlist", ErrToolForbidden, c.ToolID)
		}
		if p.Taxonomy != nil {
			if _, ok := p.Taxonomy.Get(c.CategoryID); !ok {
				return AssessmentPlan{}, fmt.Errorf("%w: unknown taxonomy category %q", ErrInvalidAssessmentOp, c.CategoryID)
			}
		}
		method := strings.ToUpper(strings.TrimSpace(c.HTTPMethod))
		if method == "" {
			method = "GET"
		}
		if err := ValidateTargetAction(decision, snap, c.AffectedAsset, method); err != nil {
			return AssessmentPlan{}, err
		}
		planOut.Procedures = append(planOut.Procedures, VerificationProcedure{
			ID:           fmt.Sprintf("proc-%03d", idx+1),
			CandidateID:  c.ID,
			CategoryID:   c.CategoryID,
			TaxonomyRefs: append([]FrameworkReference(nil), c.TaxonomyRefs...),
			ToolID:       strings.ToLower(strings.TrimSpace(c.ToolID)),
			TargetURL:    c.AffectedAsset,
			HTTPMethod:   method,
			Method:       c.VerificationMethod,
		})
	}
	return planOut, nil
}

// 4. Controlled Exploitation Engine — executes approved procedures only (never arbitrary commands).
type ProcedureOutcome struct {
	ProcedureID        string   `json:"procedure_id"`
	Executed           bool     `json:"executed"`
	Blocked            bool     `json:"blocked"`
	BlockedReason      string   `json:"blocked_reason,omitempty"`
	Reproduced         bool     `json:"reproduced"`
	EvidenceRefs       []string `json:"evidence_refs,omitempty"`
	EvidenceSnippet    string   `json:"evidence_snippet,omitempty"`
	DemonstratedImpact string   `json:"demonstrated_impact,omitempty"`
}

// ProcedureExecutor abstracts isolated worker execution for a single approved procedure.
type ProcedureExecutor interface {
	ExecuteProcedure(ctx context.Context, proc VerificationProcedure, egress EgressPolicyConfig) (ProcedureOutcome, error)
	Cleanup(ctx context.Context, planHash string) error
}

type ControlledExploitationEngine struct {
	Executor ProcedureExecutor
	Audit    AuditEventSink
}

func (e ControlledExploitationEngine) ExecutePlan(
	ctx context.Context,
	policyReq PolicyRequest,
	assessPlan AssessmentPlan,
) (outcomes []ProcedureOutcome, cleanupRan bool, err error) {
	if e.Executor == nil {
		return nil, false, fmt.Errorf("%w: procedure executor is required", ErrInvalidAssessmentOp)
	}
	decision, err := EvaluateAssessmentPolicy(policyReq)
	if err != nil {
		return nil, false, err
	}
	if assessPlan.PlanHash != decision.PlanHash {
		return nil, false, fmt.Errorf("%w: assessment plan hash mismatch", ErrApprovalInvalid)
	}
	if !assessPlan.Egress.ProxyOnly || assessPlan.Egress.DirectAllowed {
		return nil, false, fmt.Errorf("%w: egress must remain strictly proxy-only", ErrPolicyDenied)
	}

	defer func() {
		if decision.CleanupRequired {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = e.Executor.Cleanup(cleanupCtx, decision.PlanHash)
			cleanupRan = true
		}
	}()

	runCtx := ctx
	var cancel context.CancelFunc
	if assessPlan.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, assessPlan.Timeout)
		defer cancel()
	}

	allowedTools := make(map[string]struct{}, len(assessPlan.AllowedIDs))
	for _, id := range assessPlan.AllowedIDs {
		allowedTools[id] = struct{}{}
	}

	outcomes = make([]ProcedureOutcome, 0, len(assessPlan.Procedures))
	for i, proc := range assessPlan.Procedures {
		if i >= assessPlan.MaxSteps {
			break
		}
		if err := runCtx.Err(); err != nil {
			return outcomes, cleanupRan, err
		}
		// Never allow arbitrary AI-generated shell commands.
		if strings.TrimSpace(proc.RawShellCommand) != "" {
			e.emitAudit(runCtx, policyReq, "secassessment.command_rejected", proc.ID, map[string]any{"reason": "arbitrary_command_forbidden"})
			return outcomes, cleanupRan, fmt.Errorf("%w: procedure %q supplied raw_shell_command", ErrArbitraryCommand, proc.ID)
		}
		if _, ok := allowedTools[proc.ToolID]; !ok {
			return outcomes, cleanupRan, fmt.Errorf("%w: procedure %q uses unallowlisted tool %q", ErrToolForbidden, proc.ID, proc.ToolID)
		}
		if err := ValidateTargetAction(decision, policyReq.Snapshot, proc.TargetURL, proc.HTTPMethod); err != nil {
			return outcomes, cleanupRan, err
		}

		e.emitAudit(runCtx, policyReq, "secassessment.procedure_started", proc.ID, map[string]any{
			"tool_id":   proc.ToolID,
			"mode":      string(decision.Mode),
			"plan_hash": decision.PlanHash,
		})
		out, execErr := e.Executor.ExecuteProcedure(runCtx, proc, assessPlan.Egress)
		if execErr != nil {
			return outcomes, cleanupRan, execErr
		}
		out.EvidenceSnippet = evidence.RedactText(out.EvidenceSnippet)
		out.DemonstratedImpact = evidence.RedactText(out.DemonstratedImpact)
		outcomes = append(outcomes, out)
		e.emitAudit(runCtx, policyReq, "secassessment.procedure_finished", proc.ID, map[string]any{
			"executed":   out.Executed,
			"reproduced": out.Reproduced,
			"blocked":    out.Blocked,
		})
	}
	return outcomes, cleanupRan, nil
}

func (e ControlledExploitationEngine) emitAudit(ctx context.Context, req PolicyRequest, eventType, entityID string, meta map[string]any) {
	if e.Audit == nil {
		return
	}
	projID := req.Snapshot.ProjectID
	var projPtr *string
	if strings.TrimSpace(projID) != "" {
		projPtr = &projID
	}
	_ = e.Audit(ctx, auditlog.EntryInput{
		EventType:  eventType,
		EntityType: "security_assessment",
		EntityID:   entityID,
		ProjectID:  projPtr,
		Metadata:   meta,
	})
}

// 5. Verification Analyst — evidence-gated promotion from candidate to final verification status.
type VerificationAnalyst interface {
	Evaluate(candidate AssessmentFinding, outcome ProcedureOutcome) (AssessmentFinding, error)
}

type EvidenceGatedAnalyst struct{}

func (EvidenceGatedAnalyst) Evaluate(candidate AssessmentFinding, outcome ProcedureOutcome) (AssessmentFinding, error) {
	res := candidate
	res.EvidenceRefs = append([]string(nil), outcome.EvidenceRefs...)
	res.EvidenceSnippet = outcome.EvidenceSnippet
	res.DemonstratedImpact = outcome.DemonstratedImpact

	switch {
	case outcome.Blocked:
		res.VerificationStatus = VerificationBlocked
		res.Confidence = securityfinding.ConfidenceLow
	case !outcome.Executed:
		res.VerificationStatus = VerificationNotTested
		res.Confidence = securityfinding.ConfidenceLow
	case outcome.Reproduced && len(outcome.EvidenceRefs) > 0 && strings.TrimSpace(outcome.DemonstratedImpact) != "":
		res.VerificationStatus = VerificationConfirmed
		res.Confidence = securityfinding.ConfidenceConfirmed
	case outcome.Reproduced:
		// Never claim CONFIRMED without real supporting evidence and impact proof.
		res.VerificationStatus = VerificationPotential
		res.Confidence = securityfinding.ConfidenceMedium
	default:
		res.VerificationStatus = VerificationNotReproducible
		res.Confidence = securityfinding.ConfidenceLow
	}
	return NormalizeAndVerifyFinding(res)
}

// 6. Security Reporting Engine — deduplicates, redacts, summarizes severity & taxonomy coverage.
type AssessmentReport struct {
	PlanHash          string                     `json:"plan_hash"`
	Mode              AssessmentMode             `json:"mode"`
	Environment       EnvironmentClass           `json:"environment"`
	GeneratedAt       time.Time                  `json:"generated_at"`
	AttackSurface     AttackSurface              `json:"attack_surface"`
	SelectedTools     []ToolDescriptor           `json:"selected_tools"`
	Findings          []AssessmentFinding        `json:"findings"`
	SeverityCounts    map[string]int             `json:"severity_counts"`
	StatusCounts      map[VerificationStatus]int `json:"verification_status_counts"`
	TaxonomyCoverage  map[CoverageStatus]int     `json:"taxonomy_coverage"`
	CleanupExecuted   bool                       `json:"cleanup_executed"`
	DuplicatesDropped int                        `json:"duplicates_dropped"`
}

type SecurityReportingEngine struct {
	Taxonomy *TaxonomyRegistry
}

func (r SecurityReportingEngine) BuildReport(
	decision PolicyDecision,
	surface AttackSurface,
	selectedTools []ToolDescriptor,
	findings []AssessmentFinding,
	cleanupExecuted bool,
	now time.Time,
) (AssessmentReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	seenFP := make(map[string]struct{}, len(findings))
	deduped := make([]AssessmentFinding, 0, len(findings))
	dups := 0
	sevCounts := map[string]int{}
	statusCounts := map[VerificationStatus]int{
		VerificationConfirmed:       0,
		VerificationPotential:       0,
		VerificationNotReproducible: 0,
		VerificationBlocked:         0,
		VerificationNotTested:       0,
	}

	for _, f := range findings {
		norm, err := NormalizeAndVerifyFinding(f)
		if err != nil {
			return AssessmentReport{}, err
		}
		if _, dup := seenFP[norm.Fingerprint]; dup {
			dups++
			continue
		}
		seenFP[norm.Fingerprint] = struct{}{}
		deduped = append(deduped, norm)
		sevCounts[norm.Severity]++
		statusCounts[norm.VerificationStatus]++
	}

	var coverage map[CoverageStatus]int
	if r.Taxonomy != nil {
		coverage = r.Taxonomy.CoverageSummary()
	}

	return AssessmentReport{
		PlanHash:          decision.PlanHash,
		Mode:              decision.Mode,
		Environment:       decision.Environment,
		GeneratedAt:       now.UTC(),
		AttackSurface:     surface,
		SelectedTools:     append([]ToolDescriptor(nil), selectedTools...),
		Findings:          deduped,
		SeverityCounts:    sevCounts,
		StatusCounts:      statusCounts,
		TaxonomyCoverage:  coverage,
		CleanupExecuted:   cleanupExecuted,
		DuplicatesDropped: dups,
	}, nil
}

// AssessmentPipeline wires all 6 autonomous security assessment components end-to-end.
type AssessmentPipeline struct {
	Taxonomy  *TaxonomyRegistry
	Tools     *ToolCatalog
	Recon     ReconnaissanceAgent
	Discovery VulnerabilityDiscoveryAgent
	Planner   AttackPlanner
	Engine    ControlledExploitationEngine
	Analyst   VerificationAnalyst
	Reporter  SecurityReportingEngine
}

type PipelineInput struct {
	PolicyRequest      PolicyRequest
	RequestedToolIDs   []string
	CategoryIDs        []string
	DiscoveredPages    []exploration.DiscoveredPage
	DiscoveredElements []exploration.InteractiveElement
	MaxSteps           int
	Timeout            time.Duration
}

func (p AssessmentPipeline) Run(ctx context.Context, in PipelineInput) (AssessmentReport, error) {
	decision, err := EvaluateAssessmentPolicy(in.PolicyRequest)
	if err != nil {
		return AssessmentReport{}, err
	}
	selection, err := p.Tools.SelectTools(ToolSelectionRequest{
		TargetType:       in.PolicyRequest.Snapshot.Target.TargetType,
		Policy:           decision,
		RequestedToolIDs: in.RequestedToolIDs,
		CategoryIDs:      in.CategoryIDs,
	})
	if err != nil {
		return AssessmentReport{}, err
	}

	surface, err := p.Recon.MapAttackSurface(
		ctx,
		in.PolicyRequest.Snapshot.Target.CanonicalURL,
		in.PolicyRequest.Snapshot.Target.TargetType,
		in.DiscoveredPages,
		in.DiscoveredElements,
	)
	if err != nil {
		return AssessmentReport{}, err
	}

	candidates, err := p.Discovery.DiscoverCandidates(ctx, surface, selection.Selected)
	if err != nil {
		return AssessmentReport{}, err
	}

	assessPlan, err := p.Planner.BuildPlan(
		ctx,
		decision,
		in.PolicyRequest.Snapshot,
		surface,
		candidates,
		selection.Selected,
		in.MaxSteps,
		in.Timeout,
	)
	if err != nil {
		return AssessmentReport{}, err
	}

	outcomes, cleanupRan, execErr := p.Engine.ExecutePlan(ctx, in.PolicyRequest, assessPlan)
	if execErr != nil {
		return AssessmentReport{}, execErr
	}

	byCand := make(map[string]ProcedureOutcome, len(outcomes))
	for i, proc := range assessPlan.Procedures {
		if i < len(outcomes) {
			byCand[proc.CandidateID] = outcomes[i]
		}
	}

	evaluated := make([]AssessmentFinding, 0, len(candidates))
	for _, cand := range candidates {
		out, ok := byCand[cand.ID]
		if !ok {
			cand.VerificationStatus = VerificationNotTested
			cand.Confidence = securityfinding.ConfidenceLow
			norm, err := NormalizeAndVerifyFinding(cand)
			if err != nil {
				return AssessmentReport{}, err
			}
			evaluated = append(evaluated, norm)
			continue
		}
		f, err := p.Analyst.Evaluate(cand, out)
		if err != nil {
			return AssessmentReport{}, err
		}
		evaluated = append(evaluated, f)
	}

	return p.Reporter.BuildReport(decision, surface, selection.Selected, evaluated, cleanupRan, in.PolicyRequest.Now)
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
