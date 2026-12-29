package secassessment

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
)

// VerificationStatus defines SENTRIQ's consistent E7-T01 security finding lifecycle.
type VerificationStatus string

const (
	VerificationConfirmed       VerificationStatus = "CONFIRMED"
	VerificationPotential       VerificationStatus = "POTENTIAL"
	VerificationNotReproducible VerificationStatus = "NOT_REPRODUCIBLE"
	VerificationBlocked         VerificationStatus = "BLOCKED"
	VerificationNotTested       VerificationStatus = "NOT_TESTED"
)

// IsValidVerificationStatus reports whether s is a valid E7-T01 verification state.
func IsValidVerificationStatus(s VerificationStatus) bool {
	switch s {
	case VerificationConfirmed, VerificationPotential, VerificationNotReproducible, VerificationBlocked, VerificationNotTested:
		return true
	default:
		return false
	}
}

// AssessmentFinding is the normalized, evidence-bound, secret-redacted representation of a
// security finding across web, API, source-code, supply-chain, container, and network domains.
type AssessmentFinding struct {
	ID                 string               `json:"id"`
	ProjectID          string               `json:"project_id"`
	ExecutionJobID     string               `json:"execution_job_id,omitempty"`
	ExecutionResultID  string               `json:"execution_result_id,omitempty"`
	CategoryID         string               `json:"category_id"`
	TaxonomyRefs       []FrameworkReference `json:"taxonomy_refs"`
	ToolID             string               `json:"tool_id"`
	RuleOrTemplateID   string               `json:"rule_or_template_id"`
	Title              string               `json:"title"`
	Description        string               `json:"description"`
	AffectedAsset      string               `json:"affected_asset"`
	HTTPMethod         string               `json:"http_method,omitempty"`
	AffectedParameter  string               `json:"affected_parameter,omitempty"`
	Severity           string               `json:"severity"`
	Confidence         string               `json:"confidence"`
	VerificationMethod string               `json:"verification_method"`
	EvidenceRefs       []string             `json:"evidence_refs"`
	EvidenceSnippet    string               `json:"evidence_snippet"`
	DemonstratedImpact string               `json:"demonstrated_impact"`
	Remediation        string               `json:"remediation"`
	VerificationStatus VerificationStatus   `json:"verification_status"`
	Fingerprint        string               `json:"fingerprint"`
}

// NormalizeAndVerifyFinding validates required fields, scrubs secrets via SENTRIQ's canonical
// evidence.RedactText, enforces that CONFIRMED requires real evidence + impact, and computes
// a deterministic SHA-256 deduplication fingerprint.
func NormalizeAndVerifyFinding(in AssessmentFinding) (AssessmentFinding, error) {
	out := in
	out.CategoryID = strings.ToLower(strings.TrimSpace(in.CategoryID))
	out.ToolID = strings.ToLower(strings.TrimSpace(in.ToolID))
	out.RuleOrTemplateID = strings.TrimSpace(in.RuleOrTemplateID)
	out.Title = evidence.RedactText(strings.TrimSpace(in.Title))
	out.Description = evidence.RedactText(strings.TrimSpace(in.Description))
	out.AffectedAsset = evidence.RedactText(strings.TrimSpace(in.AffectedAsset))
	out.HTTPMethod = strings.ToUpper(strings.TrimSpace(in.HTTPMethod))
	out.AffectedParameter = evidence.RedactText(strings.TrimSpace(in.AffectedParameter))
	out.VerificationMethod = strings.TrimSpace(in.VerificationMethod)
	out.EvidenceSnippet = evidence.RedactText(strings.TrimSpace(in.EvidenceSnippet))
	out.DemonstratedImpact = evidence.RedactText(strings.TrimSpace(in.DemonstratedImpact))
	out.Remediation = evidence.RedactText(strings.TrimSpace(in.Remediation))

	if out.CategoryID == "" || out.ToolID == "" || out.RuleOrTemplateID == "" || out.Title == "" || out.AffectedAsset == "" {
		return AssessmentFinding{}, fmt.Errorf("%w: category_id, tool_id, rule_or_template_id, title, and affected_asset are required", ErrInvalidAssessmentOp)
	}
	if !securityfinding.IsValidSeverity(out.Severity) {
		return AssessmentFinding{}, fmt.Errorf("%w: invalid severity %q", ErrInvalidAssessmentOp, out.Severity)
	}
	if !securityfinding.IsValidConfidence(out.Confidence) {
		return AssessmentFinding{}, fmt.Errorf("%w: invalid confidence %q", ErrInvalidAssessmentOp, out.Confidence)
	}
	if !IsValidVerificationStatus(out.VerificationStatus) {
		return AssessmentFinding{}, fmt.Errorf("%w: invalid verification_status %q", ErrInvalidAssessmentOp, out.VerificationStatus)
	}

	cleanRefs := make([]string, 0, len(in.EvidenceRefs))
	seenRefs := make(map[string]struct{}, len(in.EvidenceRefs))
	for _, r := range in.EvidenceRefs {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			continue
		}
		if _, dup := seenRefs[trimmed]; dup {
			continue
		}
		seenRefs[trimmed] = struct{}{}
		cleanRefs = append(cleanRefs, trimmed)
	}
	out.EvidenceRefs = cleanRefs

	// Non-negotiable invariant: never report an exploit or vulnerability as CONFIRMED without actual supporting evidence.
	if out.VerificationStatus == VerificationConfirmed {
		if len(out.EvidenceRefs) == 0 || out.DemonstratedImpact == "" {
			return AssessmentFinding{}, fmt.Errorf("%w: finding %q cannot be CONFIRMED without evidence_refs and demonstrated_impact", ErrEvidenceRequired, out.RuleOrTemplateID)
		}
	}

	out.TaxonomyRefs = append([]FrameworkReference(nil), in.TaxonomyRefs...)
	out.Fingerprint = ComputeFindingFingerprint(out)
	return out, nil
}

// ComputeFindingFingerprint calculates a deterministic SHA-256 deduplication key.
func ComputeFindingFingerprint(f AssessmentFinding) string {
	canonical := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(f.ProjectID)),
		strings.ToLower(strings.TrimSpace(f.CategoryID)),
		strings.ToLower(strings.TrimSpace(f.ToolID)),
		strings.ToLower(strings.TrimSpace(f.RuleOrTemplateID)),
		strings.ToLower(strings.TrimSpace(f.AffectedAsset)),
		strings.ToUpper(strings.TrimSpace(f.HTTPMethod)),
		strings.ToLower(strings.TrimSpace(f.AffectedParameter)),
	}, "|")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ToSecurityFindingInput converts a normalized ZAP/Nuclei finding into SENTRIQ's existing
// PostgreSQL securityfinding.CreateInput contract.
func ToSecurityFindingInput(f AssessmentFinding) (securityfinding.CreateInput, error) {
	if !securityfinding.IsValidToolSource(f.ToolID) {
		return securityfinding.CreateInput{}, fmt.Errorf("%w: tool %q is not yet persisted in security_findings (supports zap, nuclei)", ErrInvalidAssessmentOp, f.ToolID)
	}
	norm, err := NormalizeAndVerifyFinding(f)
	if err != nil {
		return securityfinding.CreateInput{}, err
	}

	var cwePtr, owaspPtr, methodPtr, paramPtr *string
	for _, ref := range norm.TaxonomyRefs {
		if cwePtr == nil && ref.Framework == FrameworkMITRECWE && strings.TrimSpace(ref.Code) != "" {
			v := strings.TrimSpace(ref.Code)
			cwePtr = &v
		}
		if owaspPtr == nil && (ref.Framework == FrameworkOWASPTop10 || ref.Framework == FrameworkOWASPAPITop10) && strings.TrimSpace(ref.Code) != "" {
			v := strings.TrimSpace(ref.Code)
			owaspPtr = &v
		}
	}
	if norm.HTTPMethod != "" {
		v := norm.HTTPMethod
		methodPtr = &v
	}
	if norm.AffectedParameter != "" {
		v := norm.AffectedParameter
		paramPtr = &v
	}
	fp := norm.Fingerprint

	return securityfinding.NormalizeCreateInput(securityfinding.CreateInput{
		ProjectID:         norm.ProjectID,
		ExecutionResultID: norm.ExecutionResultID,
		ToolSource:        norm.ToolID,
		RuleOrTemplateID:  norm.RuleOrTemplateID,
		Title:             norm.Title,
		Description:       norm.Description,
		Severity:          norm.Severity,
		Confidence:        norm.Confidence,
		CWEID:             cwePtr,
		OWASPCategory:     owaspPtr,
		AffectedURL:       norm.AffectedAsset,
		HTTPMethod:        methodPtr,
		AffectedParameter: paramPtr,
		EvidenceSnippet:   norm.EvidenceSnippet,
		Remediation:       norm.Remediation,
		Fingerprint:       &fp,
	})
}
