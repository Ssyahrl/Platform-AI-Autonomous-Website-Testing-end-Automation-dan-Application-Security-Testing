package secassessment

import (
	"strings"

	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

// AutomatedConfirmationResult captures deterministic, non-LLM confirmation validation
// for a catalog vulnerability entry without modifying the frozen E7-T04-1 vulnintel files.
type AutomatedConfirmationResult struct {
	VulnerabilityID string   `json:"vulnerability_id"`
	Eligible        bool     `json:"eligible"`
	Decision        string   `json:"decision"` // VALIDATED_SIGNAL | NEEDS_HUMAN_REVIEW | REJECTED_CONTRADICTION | INSUFFICIENT_EVIDENCE
	Reasons         []string `json:"reasons"`
}

// ValidateAutomatedConfirmation evaluates whether an enriched finding + Stage 3 PoI report
// satisfies deterministic confirmation preconditions for the matched catalog entry.
// Note: This NEVER mints human CONFIRMED status; final CONFIRMED requires Stage 4 human review.
func ValidateAutomatedConfirmation(
	f EnrichedFinding,
	entry *vulnintel.VulnerabilityEntry,
	poi *ProofOfImpactReport,
) AutomatedConfirmationResult {
	res := AutomatedConfirmationResult{
		Decision: "INSUFFICIENT_EVIDENCE",
		Reasons:  []string{},
	}
	if entry == nil {
		res.Reasons = append(res.Reasons, "no matched vulnerability intelligence catalog entry")
		return res
	}
	res.VulnerabilityID = entry.VulnerabilityID

	if blocked, reason := detectEvidenceContradiction(f, entry); blocked {
		res.Decision = "REJECTED_CONTRADICTION"
		res.Reasons = append(res.Reasons, reason)
		return res
	}

	if len(f.RawFinding.EvidenceRefs) == 0 && strings.TrimSpace(f.RawFinding.EvidenceSnippet) == "" {
		res.Reasons = append(res.Reasons, "missing evidence references and redacted evidence snippet")
		return res
	}
	if strings.TrimSpace(f.RawFinding.AffectedAsset) == "" {
		res.Reasons = append(res.Reasons, "missing affected_asset binding")
		return res
	}

	if poi == nil {
		res.Decision = "NEEDS_HUMAN_REVIEW"
		res.Reasons = append(res.Reasons, "Stage 3 Proof of Impact assessment has not been executed yet")
		return res
	}
	if poi.RawFindingIntegrity == DigestIntegrityMismatch {
		res.Decision = "REJECTED_CONTRADICTION"
		res.Reasons = append(res.Reasons, "Stage 3 raw finding digest integrity mismatch")
		return res
	}
	if poi.TargetEvidenceStage == StageEvidenceInsufficient {
		res.Decision = "INSUFFICIENT_EVIDENCE"
		res.Reasons = append(res.Reasons, "Stage 3 evidence validation reported INSUFFICIENT_EVIDENCE")
		return res
	}
	if poi.TargetEvidenceStage == StageEvidenceValidated {
		res.Eligible = true
		res.Decision = "VALIDATED_SIGNAL"
		res.Reasons = append(res.Reasons, "catalog match, non-contradictory evidence, and Stage 3 EVIDENCE_VALIDATED satisfied; ready for Stage 4 human confirmation")
		return res
	}

	res.Decision = "NEEDS_HUMAN_REVIEW"
	res.Reasons = append(res.Reasons, "evidence validation status requires human analyst review")
	return res
}
