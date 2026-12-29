package secassessment

import (
	"testing"

	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

func TestValidateAutomatedConfirmation(t *testing.T) {
	t.Parallel()
	sqli := &vulnintel.VulnerabilityEntry{
		VulnerabilityID:     "VULN-WEB-SQLI",
		WeaknessIdentifiers: []vulnintel.FrameworkMapping{{Framework: vulnintel.FrameworkCWE, Identifier: "CWE-89"}},
	}

	// Contradiction rejected.
	r1 := ValidateAutomatedConfirmation(EnrichedFinding{
		RawFinding: AssessmentFinding{
			AffectedAsset: "/items",
			Description:   "Endpoint uses parameterized query with bound placeholders ($1)",
			EvidenceRefs:  []string{"ev-1"},
		},
	}, sqli, nil)
	if r1.Decision != "REJECTED_CONTRADICTION" || r1.Eligible {
		t.Fatalf("expected REJECTED_CONTRADICTION, got %+v", r1)
	}

	// Missing evidence rejected as insufficient.
	r2 := ValidateAutomatedConfirmation(EnrichedFinding{
		RawFinding: AssessmentFinding{AffectedAsset: "/items"},
	}, sqli, nil)
	if r2.Decision != "INSUFFICIENT_EVIDENCE" || r2.Eligible {
		t.Fatalf("expected INSUFFICIENT_EVIDENCE, got %+v", r2)
	}

	// Valid Stage 3 PoI yields VALIDATED_SIGNAL (eligible for human Stage 4 confirmation).
	r3 := ValidateAutomatedConfirmation(EnrichedFinding{
		RawFinding: AssessmentFinding{
			AffectedAsset:   "/items?id=1",
			EvidenceRefs:    []string{"ev-1"},
			EvidenceSnippet: "ERROR: syntax error at or near '",
		},
	}, sqli, &ProofOfImpactReport{TargetEvidenceStage: StageEvidenceValidated})
	if r3.Decision != "VALIDATED_SIGNAL" || !r3.Eligible {
		t.Fatalf("expected VALIDATED_SIGNAL, got %+v", r3)
	}
}
