package execution

import (
	"context"
	"fmt"
	"sync"

	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

var (
	defaultVulnIntelOnce sync.Once
	defaultVulnIntelReg  *vulnintel.Registry
	defaultVulnIntelErr  error
)

// DefaultVulnIntelRegistry returns the process-wide validated E7-T04-1 vulnerability
// intelligence registry initialized lazily without modifying E7-T04-1 files.
func DefaultVulnIntelRegistry() (*vulnintel.Registry, error) {
	defaultVulnIntelOnce.Do(func() {
		defaultVulnIntelReg, defaultVulnIntelErr = vulnintel.NewDefaultRegistry()
	})
	return defaultVulnIntelReg, defaultVulnIntelErr
}

// accumulateVulnIntelAudit enriches cand deterministically for audit provenance ONLY.
// It never mutates cand, drops findings, or promotes confirmation status.
func accumulateVulnIntelAudit(reg *vulnintel.Registry, cand secassessment.AssessmentFinding, sum *secassessment.EnrichmentSummary) {
	if reg == nil || sum == nil {
		return
	}
	ef, err := secassessment.EnrichFindingWithRegistry(reg, cand)
	if err != nil {
		return
	}
	sum.Total++
	switch ef.MappingStatus {
	case secassessment.MappingMappedDeterministic:
		sum.Mapped++
	case secassessment.MappingUnmapped:
		sum.Unmapped++
	case secassessment.MappingNeedsValidation:
		sum.NeedsValidation++
	case secassessment.MappingConflictingTaxonomy:
		sum.Conflicting++
	case secassessment.MappingInvalidIdentifier:
		sum.InvalidID++
	case secassessment.MappingFalsePositive:
		sum.FalsePositive++
	}
}

func vulnIntelAuditMetadata(sum secassessment.EnrichmentSummary) map[string]any {
	return map[string]any{
		"taxonomy_version": vulnintel.TaxonomyVersion,
		"total":            sum.Total,
		"mapped":           sum.Mapped,
		"unmapped":         sum.Unmapped,
		"needs_validation": sum.NeedsValidation,
		"conflicting":      sum.Conflicting,
		"invalid_id":       sum.InvalidID,
		"false_positive":   sum.FalsePositive,
	}
}

// EnrichAndVerifyScannerFindings executes Phase 1 (deterministic vulnintel registry enrichment)
// followed by Phase 2 (optional AI-assisted identifier verification via BYOAI router + Privacy Gate)
// strictly outside database transactions. Raw scanner findings and evidence are preserved unchanged.
func EnrichAndVerifyScannerFindings(
	ctx context.Context,
	reg *vulnintel.Registry,
	verifier *secassessment.AIIdentifierVerifier,
	caller router.Caller,
	projectID string,
	modelConfigID string,
	confidential bool,
	findings []secassessment.AssessmentFinding,
) ([]secassessment.EnrichedFinding, secassessment.EnrichmentSummary, error) {
	if reg == nil {
		var err error
		reg, err = DefaultVulnIntelRegistry()
		if err != nil {
			return nil, secassessment.EnrichmentSummary{}, fmt.Errorf("init vulnintel registry: %w", err)
		}
	}
	enriched, sum, err := secassessment.EnrichFindingsWithRegistry(reg, findings)
	if err != nil {
		return nil, secassessment.EnrichmentSummary{}, err
	}
	if verifier == nil {
		return enriched, sum, nil
	}
	out := make([]secassessment.EnrichedFinding, len(enriched))
	for i, ef := range enriched {
		verified, _, vErr := verifier.Verify(ctx, secassessment.VerifyIdentifierRequest{
			Caller:          caller,
			ModelConfigID:   modelConfigID,
			Confidential:    confidential,
			ProjectID:       projectID,
			Finding:         ef,
			EvidencePresent: len(ef.RawFinding.EvidenceRefs) > 0,
		})
		if vErr != nil {
			return nil, secassessment.EnrichmentSummary{}, vErr
		}
		out[i] = verified
	}
	return out, sum, nil
}
