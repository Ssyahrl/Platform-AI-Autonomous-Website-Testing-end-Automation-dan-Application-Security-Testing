package secassessment

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

// E7-T04-2 explicit separation of the four security finding lifecycle stages.
// Scanner detection and AI identifier verification NEVER imply evidence validation
// or vulnerability confirmation.

// DetectionStageStatus records Stage 1 (Scanner Detection).
type DetectionStageStatus string

const (
	StageDetectionDetected DetectionStageStatus = "DETECTED"
)

// AIVerificationStageStatus records Stage 2 (AI Identifier Verification).
type AIVerificationStageStatus string

const (
	StageAIPending               AIVerificationStageStatus = "PENDING"
	StageAIVerified              AIVerificationStageStatus = "VERIFIED"
	StageAINeedsValidation       AIVerificationStageStatus = "NEEDS_VALIDATION"
	StageAIConflicting           AIVerificationStageStatus = "CONFLICTING"
	StageAIRejectedHallucination AIVerificationStageStatus = "REJECTED_HALLUCINATION"
	StageAIUnmapped              AIVerificationStageStatus = "UNMAPPED"
	StageAIDegradedFallback      AIVerificationStageStatus = "DEGRADED_FALLBACK"
	StageAISkippedNoModel        AIVerificationStageStatus = "SKIPPED_NO_MODEL"
)

// EvidenceValidationStageStatus records Stage 3 (Controlled Evidence Validation).
type EvidenceValidationStageStatus string

const (
	StageEvidenceNotValidated EvidenceValidationStageStatus = "NOT_VALIDATED"
	StageEvidenceInsufficient EvidenceValidationStageStatus = "INSUFFICIENT_EVIDENCE"
	StageEvidencePartial      EvidenceValidationStageStatus = "PARTIAL_EVIDENCE"
	StageEvidenceValidated    EvidenceValidationStageStatus = "EVIDENCE_VALIDATED"
)

// ConfirmationStageStatus records Stage 4 (Vulnerability Confirmation).
type ConfirmationStageStatus string

const (
	StageConfirmPotential     ConfirmationStageStatus = "POTENTIAL"
	StageConfirmUnconfirmed   ConfirmationStageStatus = "UNCONFIRMED"
	StageConfirmConfirmed     ConfirmationStageStatus = "CONFIRMED"
	StageConfirmInconclusive  ConfirmationStageStatus = "INCONCLUSIVE"
	StageConfirmFalsePositive ConfirmationStageStatus = "FALSE_POSITIVE"
)

// MappingStatus summarizes deterministic registry enrichment status before/after AI review.
type MappingStatus string

const (
	MappingUnmapped            MappingStatus = "UNMAPPED"
	MappingMappedDeterministic MappingStatus = "MAPPED_DETERMINISTIC"
	MappingNeedsValidation     MappingStatus = "NEEDS_VALIDATION"
	MappingConflictingTaxonomy MappingStatus = "CONFLICTING_TAXONOMY"
	MappingInvalidIdentifier   MappingStatus = "INVALID_IDENTIFIER"
	MappingFalsePositive       MappingStatus = "FALSE_POSITIVE"
)

var (
	ErrInvalidStageTransition = errors.New("secassessment: invalid finding lifecycle stage transition")
	ErrLLMCannotConfirm       = errors.New("secassessment: LLM or passive scanner cannot confirm a vulnerability")
	ErrNilVulnIntelRegistry   = errors.New("secassessment: vulnintel registry is required")
)

// FindingLifecycle tracks the four distinct verification stages independently.
type FindingLifecycle struct {
	Detection          DetectionStageStatus          `json:"detection_status"`
	AIVerification     AIVerificationStageStatus     `json:"ai_verification_status"`
	EvidenceValidation EvidenceValidationStageStatus `json:"evidence_validation_status"`
	Confirmation       ConfirmationStageStatus       `json:"confirmation_status"`
	UpdatedBy          string                        `json:"updated_by"`
	UpdatedAt          time.Time                     `json:"updated_at"`
}

// InitialLifecycle returns the mandatory fail-closed lifecycle for any newly detected finding.
func InitialLifecycle(now time.Time) FindingLifecycle {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return FindingLifecycle{
		Detection:          StageDetectionDetected,
		AIVerification:     StageAIPending,
		EvidenceValidation: StageEvidenceNotValidated,
		Confirmation:       StageConfirmPotential,
		UpdatedBy:          "scanner_ingestion",
		UpdatedAt:          now.UTC(),
	}
}

func isForbiddenConfirmer(actor string) bool {
	norm := strings.ToLower(strings.TrimSpace(actor))
	switch norm {
	case "", "llm", "ai", "ai_verifier", "ai_identifier_verifier", "scanner", "scanner_passive", "zap", "nuclei", "gitleaks", "semgrep":
		return true
	default:
		return strings.HasPrefix(norm, "llm_") || strings.HasPrefix(norm, "ai_")
	}
}

// AdvanceEvidenceValidation explicitly transitions Stage 3 while enforcing that
// Stage 4 (Confirmation) is NEVER implicitly promoted.
func (f *EnrichedFinding) AdvanceEvidenceValidation(status EvidenceValidationStageStatus, actor string, now time.Time) error {
	if f == nil {
		return ErrInvalidAssessmentOp
	}
	switch status {
	case StageEvidenceNotValidated, StageEvidenceInsufficient, StageEvidencePartial, StageEvidenceValidated:
	default:
		return fmt.Errorf("%w: unknown evidence validation status %q", ErrInvalidStageTransition, status)
	}
	if strings.TrimSpace(actor) == "" {
		return fmt.Errorf("%w: actor required for evidence validation transition", ErrInvalidStageTransition)
	}
	if status == StageEvidenceValidated && len(f.RawFinding.EvidenceRefs) == 0 {
		return fmt.Errorf("%w: %s requires preserved raw evidence_refs", ErrEvidenceRequired, StageEvidenceValidated)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	f.Lifecycle.EvidenceValidation = status
	f.Lifecycle.UpdatedBy = strings.TrimSpace(actor)
	f.Lifecycle.UpdatedAt = now.UTC()
	return nil
}

// ConfirmFinding enforces fail-closed transition to Stage 4 (CONFIRMED).
// Rejects LLM/AI/scanner actors, unmapped or conflicting taxonomy, missing evidence validation,
// missing evidence_refs, or missing demonstrated impact.
func (f *EnrichedFinding) ConfirmFinding(actor, demonstratedImpact string, now time.Time) error {
	if f == nil {
		return ErrInvalidAssessmentOp
	}
	if isForbiddenConfirmer(actor) {
		return fmt.Errorf("%w: actor %q is not authorized to confirm vulnerabilities", ErrLLMCannotConfirm, actor)
	}
	if f.MappingStatus == MappingUnmapped || f.MappingStatus == MappingConflictingTaxonomy || f.MappingStatus == MappingInvalidIdentifier {
		return fmt.Errorf("%w: cannot confirm finding with mapping_status=%s", ErrInvalidStageTransition, f.MappingStatus)
	}
	if f.Lifecycle.EvidenceValidation != StageEvidenceValidated {
		return fmt.Errorf("%w: cannot confirm while evidence_validation_status=%s (must be EVIDENCE_VALIDATED)", ErrInvalidStageTransition, f.Lifecycle.EvidenceValidation)
	}
	if len(f.RawFinding.EvidenceRefs) == 0 {
		return fmt.Errorf("%w: CONFIRMED requires non-empty raw evidence_refs", ErrEvidenceRequired)
	}
	impact := evidence.RedactText(strings.TrimSpace(demonstratedImpact))
	if impact == "" {
		return fmt.Errorf("%w: CONFIRMED requires non-empty demonstrated_impact", ErrEvidenceRequired)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	f.DemonstratedImpact = impact
	f.Lifecycle.Confirmation = StageConfirmConfirmed
	f.Lifecycle.UpdatedBy = strings.TrimSpace(actor)
	f.Lifecycle.UpdatedAt = now.UTC()
	return nil
}

// IdentifierProvenance records the exact framework, relation, origin, and registry verification state
// of a single vulnerability identifier linked to a finding.
type IdentifierProvenance struct {
	Source             string                    `json:"source"` // scanner | vulnintel_registry | ai_verified
	Framework          vulnintel.FrameworkType   `json:"framework"`
	Identifier         string                    `json:"identifier"`
	Relation           vulnintel.MappingRelation `json:"relation"`
	ReviewStatus       vulnintel.ReviewStatus    `json:"review_status"`
	VerifiedByRegistry bool                      `json:"verified_by_registry"`
	ValidSyntax        bool                      `json:"valid_syntax"`
	Reason             string                    `json:"reason,omitempty"`
}

// EnrichedFinding pairs an immutable raw scanner AssessmentFinding with deterministic
// vulnintel registry mapping, optional AI identifier verification, and the 4-stage lifecycle.
type EnrichedFinding struct {
	// RawFinding preserves the original normalized scanner finding and evidence untouched.
	RawFinding             AssessmentFinding              `json:"raw_finding"`
	RegistryClassification vulnintel.ClassificationResult `json:"registry_classification"`
	MappingStatus          MappingStatus                  `json:"mapping_status"`
	MappedIdentifiers      []IdentifierProvenance         `json:"mapped_identifiers"`
	InvalidIdentifiers     []IdentifierProvenance         `json:"invalid_identifiers,omitempty"`
	TaxonomyConflicts      []string                       `json:"taxonomy_conflicts,omitempty"`
	DemonstratedImpact     string                         `json:"demonstrated_impact,omitempty"`
	AIVerification         *AIVerificationResult          `json:"ai_verification,omitempty"`
	Lifecycle              FindingLifecycle               `json:"lifecycle"`
	TaxonomyVersion        string                         `json:"taxonomy_version"`
}

// EnrichmentSummary aggregates deterministic registry enrichment counts for audit logging.
type EnrichmentSummary struct {
	Total           int `json:"total"`
	Mapped          int `json:"mapped"`
	Unmapped        int `json:"unmapped"`
	NeedsValidation int `json:"needs_validation"`
	Conflicting     int `json:"conflicting"`
	InvalidID       int `json:"invalid_identifier"`
	FalsePositive   int `json:"false_positive"`
}

// CloneAssessmentFinding returns a deep copy so raw scanner data and evidence are never mutated.
func CloneAssessmentFinding(in AssessmentFinding) AssessmentFinding {
	out := in
	if in.TaxonomyRefs != nil {
		out.TaxonomyRefs = append([]FrameworkReference(nil), in.TaxonomyRefs...)
	}
	if in.EvidenceRefs != nil {
		out.EvidenceRefs = append([]string(nil), in.EvidenceRefs...)
	}
	return out
}

func mapSecFrameworkToVulnIntel(fw FrameworkID) (vulnintel.FrameworkType, vulnintel.MappingRelation, bool) {
	switch fw {
	case FrameworkMITRECWE:
		return vulnintel.FrameworkCWE, vulnintel.RelationWeaknessClass, true
	case FrameworkCVE:
		return vulnintel.FrameworkCVE, vulnintel.RelationInstanceCVE, true
	case FrameworkMITRECAPEC:
		return vulnintel.FrameworkCAPEC, vulnintel.RelationAttackPattern, true
	case FrameworkOWASPTop10:
		return vulnintel.FrameworkOWASPTop10, vulnintel.RelationRiskCategory, true
	case FrameworkOWASPAPITop10:
		return vulnintel.FrameworkOWASPAPITop10, vulnintel.RelationRiskCategory, true
	case FrameworkOWASPASVS:
		return vulnintel.FrameworkOWASPASVS, vulnintel.RelationVerificationReq, true
	case FrameworkMITREATTACK:
		return vulnintel.FrameworkMITREATTACK, vulnintel.RelationAdversaryTechnique, true
	default:
		return "", "", false
	}
}

func normalizeIDByFramework(fw vulnintel.FrameworkType, raw string) string {
	id := strings.ToUpper(strings.TrimSpace(raw))
	if id == "" {
		return ""
	}
	if fw == vulnintel.FrameworkCWE && !strings.HasPrefix(id, "CWE-") {
		id = "CWE-" + id
	}
	return id
}

func mapSeverityToVulnIntel(sev string) vulnintel.SeverityLevel {
	switch strings.TrimSpace(sev) {
	case "Critical":
		return vulnintel.SeverityCritical
	case "High":
		return vulnintel.SeverityHigh
	case "Medium":
		return vulnintel.SeverityMedium
	case "Low":
		return vulnintel.SeverityLow
	case "Informational":
		return vulnintel.SeverityInformational
	default:
		return ""
	}
}

// EnrichFindingWithRegistry deterministically maps an AssessmentFinding against the E7-T04-1
// vulnintel.Registry without mutating the raw finding, fabricating IDs, or confirming vulnerabilities.
func EnrichFindingWithRegistry(reg *vulnintel.Registry, finding AssessmentFinding) (EnrichedFinding, error) {
	if reg == nil {
		return EnrichedFinding{}, ErrNilVulnIntelRegistry
	}
	raw := CloneAssessmentFinding(finding)
	now := time.Now().UTC()
	lifecycle := InitialLifecycle(now)

	var (
		cweIDs     []string
		owaspIDs   []string
		cveIDs     []string
		mapped     []IdentifierProvenance
		invalid    []IdentifierProvenance
		cweDomains = make(map[vulnintel.DomainID]string)
		conflicts  []string
	)

	// 1. Validate every scanner-supplied identifier strictly before matching.
	for _, ref := range raw.TaxonomyRefs {
		fw, rel, supported := mapSecFrameworkToVulnIntel(ref.Framework)
		if !supported {
			invalid = append(invalid, IdentifierProvenance{
				Source:             "scanner:" + raw.ToolID,
				Framework:          vulnintel.FrameworkType(ref.Framework),
				Identifier:         strings.TrimSpace(ref.Code),
				Relation:           vulnintel.RelationUnmapped,
				ReviewStatus:       vulnintel.ReviewRequired,
				VerifiedByRegistry: false,
				ValidSyntax:        false,
				Reason:             fmt.Sprintf("unsupported framework %q for vulnintel mapping", ref.Framework),
			})
			continue
		}
		normID := normalizeIDByFramework(fw, ref.Code)
		fm := vulnintel.FrameworkMapping{
			Framework:    fw,
			Identifier:   normID,
			Relation:     rel,
			Provenance:   "scanner:" + raw.ToolID,
			ReviewStatus: vulnintel.ReviewRequired,
		}
		if err := vulnintel.ValidateFrameworkMapping(fm); err != nil {
			invalid = append(invalid, IdentifierProvenance{
				Source:             "scanner:" + raw.ToolID,
				Framework:          fw,
				Identifier:         strings.TrimSpace(ref.Code),
				Relation:           rel,
				ReviewStatus:       vulnintel.ReviewRequired,
				VerifiedByRegistry: false,
				ValidSyntax:        false,
				Reason:             err.Error(),
			})
			continue
		}
		switch fw {
		case vulnintel.FrameworkCWE:
			cweIDs = append(cweIDs, normID)
			if hits := reg.LookupByCWE(normID); len(hits) > 0 {
				if _, exists := cweDomains[hits[0].Domain]; !exists {
					cweDomains[hits[0].Domain] = normID
				}
			}
		case vulnintel.FrameworkOWASPTop10, vulnintel.FrameworkOWASPAPITop10:
			owaspIDs = append(owaspIDs, normID)
		case vulnintel.FrameworkCVE:
			cveIDs = append(cveIDs, normID)
		}
		mapped = append(mapped, IdentifierProvenance{
			Source:             "scanner:" + raw.ToolID,
			Framework:          fw,
			Identifier:         normID,
			Relation:           rel,
			ReviewStatus:       vulnintel.ReviewRequired,
			VerifiedByRegistry: false,
			ValidSyntax:        true,
			Reason:             "scanner-supplied identifier passed syntax validation",
		})
	}

	// Detect conflicting CWE domains across scanner references.
	if len(cweDomains) > 1 {
		keys := make([]string, 0, len(cweDomains))
		for d, id := range cweDomains {
			keys = append(keys, fmt.Sprintf("%s(%s)", id, d))
		}
		sort.Strings(keys)
		conflicts = append(conflicts, "scanner CWE identifiers span conflicting vulnintel domains: "+strings.Join(keys, ", "))
	}

	// 2. Run deterministic E7-T04-1 registry classification.
	// Note: title fallback is intentionally suppressed if the scanner supplied invalid CWE/OWASP
	// identifiers so we never silently force a mapping from a malformed claim.
	titleForMatch := raw.Title
	if len(invalid) > 0 && len(cweIDs) == 0 && len(owaspIDs) == 0 {
		titleForMatch = ""
	}
	cls := reg.ClassifyFinding(vulnintel.NormalizedFindingInput{
		ToolSource:       raw.ToolID,
		RuleOrTemplateID: raw.RuleOrTemplateID,
		Title:            titleForMatch,
		CWEIDs:           cweIDs,
		OWASPIDs:         owaspIDs,
		CVEIDs:           cveIDs,
		Severity:         mapSeverityToVulnIntel(raw.Severity),
		HasEvidence:      len(raw.EvidenceRefs) > 0,
		FalsePositiveTag: strings.EqualFold(raw.Confidence, "FalsePositive"),
	})

	// 3. Verify scanner OWASP claims against the matched registry entry to detect conflicting taxonomy.
	var verifiedEntry *vulnintel.VulnerabilityEntry
	if cls.Matched && cls.VulnerabilityID != "" {
		if entry, ok := reg.Get(cls.VulnerabilityID); ok {
			verifiedEntry = &entry
			entryOWASP := make(map[string]struct{}, len(entry.OWASPMappings))
			for _, m := range entry.OWASPMappings {
				if m.ReviewStatus == vulnintel.ReviewVerified && (m.Framework == vulnintel.FrameworkOWASPTop10 || m.Framework == vulnintel.FrameworkOWASPAPITop10) {
					entryOWASP[strings.ToUpper(strings.TrimSpace(m.Identifier))] = struct{}{}
				}
			}
			// Only flag OWASP conflict when the finding matched by CWE (more specific than OWASP)
			// and the matched entry actually defines verified OWASP risk categories.
			if len(cweIDs) > 0 && len(entryOWASP) > 0 && len(owaspIDs) > 0 {
				var mismatched []string
				for _, ow := range owaspIDs {
					if _, ok := entryOWASP[ow]; !ok {
						mismatched = append(mismatched, ow)
					}
				}
				if len(mismatched) > 0 {
					sort.Strings(mismatched)
					conflicts = append(conflicts, fmt.Sprintf("scanner OWASP %s conflicts with %s verified OWASP mapping", strings.Join(mismatched, ","), entry.VulnerabilityID))
				}
			}

			// Mark matching scanner identifiers as registry-verified and append verified entry links.
			verifiedSet := make(map[string]vulnintel.FrameworkMapping)
			appendVerified := func(ms []vulnintel.FrameworkMapping) {
				for _, m := range ms {
					if m.ReviewStatus == vulnintel.ReviewVerified {
						verifiedSet[strings.ToUpper(strings.TrimSpace(m.Identifier))] = m
					}
				}
			}
			appendVerified(entry.WeaknessIdentifiers)
			appendVerified(entry.CVEIdentifiers)
			appendVerified(entry.CAPECIdentifiers)
			appendVerified(entry.OWASPMappings)
			appendVerified(entry.AttackTechniqueMappings)

			seenIDs := make(map[string]struct{}, len(mapped))
			for i := range mapped {
				key := strings.ToUpper(mapped[i].Identifier)
				seenIDs[key] = struct{}{}
				if vm, ok := verifiedSet[key]; ok {
					mapped[i].VerifiedByRegistry = true
					mapped[i].ReviewStatus = vulnintel.ReviewVerified
					mapped[i].Reason = fmt.Sprintf("confirmed against %s (%s)", entry.VulnerabilityID, vm.Provenance)
				}
			}
			// Include verified registry mappings (CWE/OWASP/CAPEC/ATT&CK/CVE) with clear provenance.
			var extraKeys []string
			for k := range verifiedSet {
				if _, exists := seenIDs[k]; !exists {
					extraKeys = append(extraKeys, k)
				}
			}
			sort.Strings(extraKeys)
			for _, k := range extraKeys {
				vm := verifiedSet[k]
				mapped = append(mapped, IdentifierProvenance{
					Source:             "vulnintel_registry:" + entry.VulnerabilityID,
					Framework:          vm.Framework,
					Identifier:         vm.Identifier,
					Relation:           vm.Relation,
					ReviewStatus:       vm.ReviewStatus,
					VerifiedByRegistry: true,
					ValidSyntax:        true,
					Reason:             vm.Provenance,
				})
			}
		}
	}

	// 4. Determine honest, fail-closed mapping status (never CONFIRMED).
	var mappingStatus MappingStatus
	switch {
	case cls.State == vulnintel.EvalFalsePositive:
		mappingStatus = MappingFalsePositive
		lifecycle.Confirmation = StageConfirmFalsePositive
		lifecycle.AIVerification = StageAISkippedNoModel
	case len(conflicts) > 0:
		mappingStatus = MappingConflictingTaxonomy
		lifecycle.AIVerification = StageAIConflicting
	case len(invalid) > 0 && !cls.Matched:
		mappingStatus = MappingInvalidIdentifier
		lifecycle.AIVerification = StageAINeedsValidation
	case !cls.Matched:
		mappingStatus = MappingUnmapped
		lifecycle.AIVerification = StageAIUnmapped
	case len(raw.EvidenceRefs) == 0 || len(invalid) > 0:
		mappingStatus = MappingNeedsValidation
		lifecycle.AIVerification = StageAINeedsValidation
	default:
		mappingStatus = MappingMappedDeterministic
		if verifiedEntry != nil && len(cveIDs) > 0 {
			// CVE identifiers are instance-specific and not pre-verified in baseline catalog.
			hasUnverifiedCVE := false
			for _, m := range mapped {
				if m.Framework == vulnintel.FrameworkCVE && !m.VerifiedByRegistry {
					hasUnverifiedCVE = true
					break
				}
			}
			if hasUnverifiedCVE {
				mappingStatus = MappingNeedsValidation
				lifecycle.AIVerification = StageAINeedsValidation
			}
		}
	}

	// Stage 3 starts strictly NOT_VALIDATED (or INSUFFICIENT_EVIDENCE when raw evidence refs are absent).
	if len(raw.EvidenceRefs) == 0 {
		lifecycle.EvidenceValidation = StageEvidenceInsufficient
	} else {
		lifecycle.EvidenceValidation = StageEvidenceNotValidated
	}

	return EnrichedFinding{
		RawFinding:             raw,
		RegistryClassification: cls,
		MappingStatus:          mappingStatus,
		MappedIdentifiers:      mapped,
		InvalidIdentifiers:     invalid,
		TaxonomyConflicts:      conflicts,
		Lifecycle:              lifecycle,
		TaxonomyVersion:        vulnintel.TaxonomyVersion,
	}, nil
}

// EnrichFindingsWithRegistry enriches a batch of scanner findings deterministically and returns summary stats.
func EnrichFindingsWithRegistry(reg *vulnintel.Registry, findings []AssessmentFinding) ([]EnrichedFinding, EnrichmentSummary, error) {
	if reg == nil {
		return nil, EnrichmentSummary{}, ErrNilVulnIntelRegistry
	}
	out := make([]EnrichedFinding, 0, len(findings))
	var sum EnrichmentSummary
	for _, f := range findings {
		ef, err := EnrichFindingWithRegistry(reg, f)
		if err != nil {
			return nil, EnrichmentSummary{}, err
		}
		out = append(out, ef)
		sum.Total++
		switch ef.MappingStatus {
		case MappingMappedDeterministic:
			sum.Mapped++
		case MappingUnmapped:
			sum.Unmapped++
		case MappingNeedsValidation:
			sum.NeedsValidation++
		case MappingConflictingTaxonomy:
			sum.Conflicting++
		case MappingInvalidIdentifier:
			sum.InvalidID++
		case MappingFalsePositive:
			sum.FalsePositive++
		}
	}
	return out, sum, nil
}
