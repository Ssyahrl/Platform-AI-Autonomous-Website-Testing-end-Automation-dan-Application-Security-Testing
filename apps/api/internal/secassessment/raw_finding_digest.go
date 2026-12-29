package secassessment

import (
	"fmt"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

// RawFindingDigestVersionV1 pins the RFC 8785 canonical digest schema for 00012 raw findings.
const RawFindingDigestVersionV1 = "raw_finding.v1"

// DigestIntegrityStatus reports the result of recomputing a parent finding's canonical digest.
type DigestIntegrityStatus string

const (
	DigestIntegrityMatch          DigestIntegrityStatus = "MATCH"
	DigestIntegrityMismatch       DigestIntegrityStatus = "MISMATCH"
	DigestIntegrityUnknownVersion DigestIntegrityStatus = "UNKNOWN_VERSION"
)

// CanonicalSecurityFindingV1 contains ALL immutable scanner-sourced columns of
// security_findings (migration 00012). Zero omitempty tags ensure SQL NULL serializes
// explicitly as JSON null rather than colliding with empty string or being dropped.
// Mutable QA triage columns (status, triage_note, created_at, updated_at) are excluded.
type CanonicalSecurityFindingV1 struct {
	SchemaVersion     string  `json:"schema_version"`
	SourceTable       string  `json:"source_table"`
	ID                string  `json:"id"`
	ProjectID         string  `json:"project_id"`
	ExecutionResultID string  `json:"execution_result_id"`
	ToolSource        string  `json:"tool_source"`
	RuleOrTemplateID  string  `json:"rule_or_template_id"`
	Title             string  `json:"title"`
	Description       string  `json:"description"`
	Severity          string  `json:"severity"`
	Confidence        string  `json:"confidence"`
	CWEID             *string `json:"cwe_id"`
	OWASPCategory     *string `json:"owasp_category"`
	AffectedURL       string  `json:"affected_url"`
	HTTPMethod        *string `json:"http_method"`
	AffectedParameter *string `json:"affected_parameter"`
	EvidenceSnippet   string  `json:"evidence_snippet"`
	Remediation       string  `json:"remediation"`
	Fingerprint       *string `json:"fingerprint"`
}

// CanonicalSourceAuditFindingV1 contains ALL immutable scanner-sourced columns of
// source_audit_findings (migration 00012). Zero omitempty tags guarantee strict null semantics.
// Mutable QA triage columns (status, triage_note, created_at, updated_at) are excluded.
type CanonicalSourceAuditFindingV1 struct {
	SchemaVersion       string  `json:"schema_version"`
	SourceTable         string  `json:"source_table"`
	ID                  string  `json:"id"`
	ProjectID           string  `json:"project_id"`
	ExecutionResultID   string  `json:"execution_result_id"`
	TargetID            *string `json:"target_id"`
	CommitSHA           string  `json:"commit_sha"`
	AnalyzerSource      string  `json:"analyzer_source"`
	FindingCategory     string  `json:"finding_category"`
	Verdict             string  `json:"verdict"`
	Severity            *string `json:"severity"`
	Title               string  `json:"title"`
	Rationale           string  `json:"rationale"`
	FilePath            string  `json:"file_path"`
	LineStart           *int    `json:"line_start"`
	LineEnd             *int    `json:"line_end"`
	CodeSnippetRedacted string  `json:"code_snippet_redacted"`
	Remediation         string  `json:"remediation"`
	Fingerprint         *string `json:"fingerprint"`
}

// ComputeSecurityFindingDigest canonicalizes f per RFC 8785 via planhash.HashValue
// and returns the lowercase 64-char SHA-256 hex digest.
func ComputeSecurityFindingDigest(f CanonicalSecurityFindingV1) (string, error) {
	f.SchemaVersion = RawFindingDigestVersionV1
	f.SourceTable = SourceTableSecurityFindings
	_, digest, err := planhash.HashValue(f)
	if err != nil {
		return "", fmt.Errorf("compute security_finding digest: %w", err)
	}
	return digest, nil
}

// ComputeSourceAuditFindingDigest canonicalizes f per RFC 8785 via planhash.HashValue
// and returns the lowercase 64-char SHA-256 hex digest.
func ComputeSourceAuditFindingDigest(f CanonicalSourceAuditFindingV1) (string, error) {
	f.SchemaVersion = RawFindingDigestVersionV1
	f.SourceTable = SourceTableSourceAuditFindings
	_, digest, err := planhash.HashValue(f)
	if err != nil {
		return "", fmt.Errorf("compute source_audit_finding digest: %w", err)
	}
	return digest, nil
}

// VerifyRawFindingDigest compares a stored version+digest against a freshly computed digest
// using planhash.EqualHash. Unknown schema versions fail explicitly as UNKNOWN_VERSION.
func VerifyRawFindingDigest(storedVersion, storedDigest string, recompute func() (string, error)) (DigestIntegrityStatus, string, error) {
	if storedVersion != RawFindingDigestVersionV1 {
		return DigestIntegrityUnknownVersion, "", nil
	}
	if recompute == nil {
		return DigestIntegrityMismatch, "", fmt.Errorf("%w: nil digest recompute function", ErrInvalidAssessmentOp)
	}
	current, err := recompute()
	if err != nil {
		return DigestIntegrityMismatch, "", err
	}
	if planhash.EqualHash(storedDigest, current) {
		return DigestIntegrityMatch, current, nil
	}
	return DigestIntegrityMismatch, current, nil
}
