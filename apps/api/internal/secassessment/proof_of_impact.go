package secassessment

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

// ProofOfImpactDecision classifies the deterministic Stage 3 evidence assessment outcome.
// None of these decisions auto-promote Stage 4 (CONFIRMED or FALSE_POSITIVE).
type ProofOfImpactDecision string

const (
	ImpactDecisionValidated              ProofOfImpactDecision = "EVIDENCE_VALIDATED"
	ImpactDecisionPartial                ProofOfImpactDecision = "PARTIAL_EVIDENCE"
	ImpactDecisionInsufficient           ProofOfImpactDecision = "INSUFFICIENT_EVIDENCE"
	ImpactDecisionNeedsValidation        ProofOfImpactDecision = "NEEDS_VALIDATION"
	ImpactDecisionFalsePositiveCandidate ProofOfImpactDecision = "FALSE_POSITIVE_CANDIDATE"
)

// ReproducibilityState records whether the observed behavior was reliably reproduced.
type ReproducibilityState string

const (
	ReproProven    ReproducibilityState = "PROVEN"
	ReproPartial   ReproducibilityState = "PARTIAL"
	ReproNotProven ReproducibilityState = "NOT_PROVEN"
	ReproNotTested ReproducibilityState = "NOT_TESTED"
)

// ValidationMode enforces SENTRIQ's safe testing boundaries.
type ValidationMode string

const (
	ValidationModePassive       ValidationMode = "PASSIVE_EVIDENCE_REVIEW"
	ValidationModeAuthorizedLab ValidationMode = "AUTHORIZED_NON_DESTRUCTIVE_LAB"
)

// SupportedProofOfImpactClasses enumerates the 7 prioritized vulnerability classes with
// implemented deterministic validators in E7-T04-3.
var SupportedProofOfImpactClasses = []string{
	"xss",
	"sqli",
	"ssrf",
	"broken_auth",
	"broken_access_control",
	"security_misconfiguration",
	"sensitive_info_exposure",
}

// EvidenceArtifact captures provenance and integrity metadata for one evidence record.
type EvidenceArtifact struct {
	EvidenceID     string `json:"evidence_id"`
	EvidenceType   string `json:"evidence_type"`
	Source         string `json:"source"`
	FileName       string `json:"file_name,omitempty"`
	MimeType       string `json:"mime_type,omitempty"`
	SizeBytes      int64  `json:"size_bytes"`
	DigestSHA256   string `json:"digest_sha256"`
	ExpectedDigest string `json:"expected_digest,omitempty"`
	IntegrityOK    bool   `json:"integrity_ok"`
	IntegrityNote  string `json:"integrity_note,omitempty"`
}

// BehaviorComparison records redacted expected vs observed security behavior.
type BehaviorComparison struct {
	ExpectedBehavior string `json:"expected_behavior"`
	ObservedBehavior string `json:"observed_behavior"`
	DeltaObserved    bool   `json:"delta_observed"`
}

// SecurityImpactAssessment captures structured impact dimensions without confirming exploitability.
type SecurityImpactAssessment struct {
	Categories                 []vulnintel.ImpactCategory `json:"categories,omitempty"`
	Summary                    string                     `json:"summary"`
	SeverityBasis              string                     `json:"severity_basis"`
	ConcreteImpactDemonstrated bool                       `json:"concrete_impact_demonstrated"`
}

// CompletenessScore quantifies which required technical evidence dimensions are satisfied.
type CompletenessScore struct {
	Score   float64  `json:"score"`
	Present []string `json:"present"`
	Missing []string `json:"missing"`
}

// ProofOfImpactRequest supplies all inputs required for deterministic Stage 3 evidence assessment.
type ProofOfImpactRequest struct {
	ProjectID               string
	SourceTable             string
	FindingID               string
	Finding                 EnrichedFinding
	RawFindingIntegrity     DigestIntegrityStatus
	ValidatorActor          string
	ValidationMode          ValidationMode
	PolicyDecision          *PolicyDecision
	AuthorizedScopeVerified bool
	ApprovalVerified        bool
	NonDestructiveOnly      bool
	Artifacts               []EvidenceArtifact
	ExpectedBehavior        string
	ObservedBehavior        string
	ReproAttempts           int
	ReproSucceeded          int
	AssessedAt              time.Time
}

// ProofOfImpactReport is the auditable, deterministic Stage 3 assessment output.
// It NEVER assigns Stage 4 CONFIRMED or FALSE_POSITIVE automatically.
type ProofOfImpactReport struct {
	FindingID            string                   `json:"finding_id"`
	ProjectID            string                   `json:"project_id"`
	SourceTable          string                   `json:"source_table"`
	TaxonomyVersion      string                   `json:"taxonomy_version"`
	VulnerabilityID      string                   `json:"vulnerability_id,omitempty"`
	VulnerabilityClass   string                   `json:"vulnerability_class"`
	AffectedComponent    string                   `json:"affected_component"`
	ValidationMode       ValidationMode           `json:"validation_mode"`
	RawFindingIntegrity  DigestIntegrityStatus    `json:"raw_finding_integrity"`
	EvidenceProvenance   []EvidenceArtifact       `json:"evidence_provenance"`
	Reproducibility      ReproducibilityState     `json:"reproducibility"`
	ReproAttempts        int                      `json:"repro_attempts"`
	ReproSucceeded       int                      `json:"repro_succeeded"`
	Behavior             BehaviorComparison       `json:"behavior"`
	Impact               SecurityImpactAssessment `json:"impact"`
	Completeness         CompletenessScore        `json:"completeness"`
	Decision             ProofOfImpactDecision    `json:"decision"`
	TargetEvidenceStage  EvidenceValidationStageStatus `json:"target_evidence_stage"`
	Confidence           string                   `json:"confidence"`
	Limitations          []string                 `json:"limitations"`
	ValidatorName           string                        `json:"validator_name"`
	ValidatorActor          string                        `json:"validator_actor"`
	RequiresHumanConfirm    bool                          `json:"requires_human_confirm"`
	DeterministicValidation *ValidatorOutput              `json:"deterministic_validation,omitempty"`
	AssessedAt              time.Time                     `json:"assessed_at"`
}

var (
	reSHA256Hex           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reSQLiErrorSignal     = regexp.MustCompile(`(?i)(sql syntax|syntax error at or near|mysql_fetch|ora-\d{4,5}|pg_query|unclosed quotation mark|sqlite3\.operationalerror|boolean[- ]diff|time[- ]delta\s*(?:>=|>)\s*\d|query structure altered)`)
	reSQLiSafeParam       = regexp.MustCompile(`(?i)(parameterized query|prepared statement|bound parameter|no sql error|static string literal)`)
	reSSRFCallbackSignal  = regexp.MustCompile(`(?i)(oob callback|canary callback|loopback fetch observed|controlled fetch confirmed|metadata response received|server fetched authorized canary|ssrf_canary_hit)`)
	reSSRFBlockedSignal   = regexp.MustCompile(`(?i)(egress blocked|proxy denied|client[- ]side redirect only|static allowlist)`)
	reAuthBypassSignal    = regexp.MustCompile(`(?i)(protected resource returned 200 without auth|unauthenticated access.*200|expired jwt accepted|unsigned jwt accepted|alg[=:]none accepted|session bypass observed|missing authentication check.*200)`)
	reAuthPublicNote      = regexp.MustCompile(`(?i)(intentionally public|public health probe|login page itself|expected 401|returned 401)`)
	reBACSignal           = regexp.MustCompile(`(?i)(cross[- ]tenant.*200|other user.*object.*200|user b accessed user a|unauthorized role.*200|horizontal privilege.*observed|vertical privilege.*observed|expected 403.*observed 200|idor verified)`)
	reBACDeniedNote       = regexp.MustCompile(`(?i)(returned 403|access denied|single[- ]user observation only|intentionally public resource)`)
	reMisconfigHeaderBad  = regexp.MustCompile(`(?i)(missing\s+(content-security-policy|strict-transport-security|x-content-type-options|x-frame-options)|unsafe-inline|unsafe-eval|debug[=:\s]+true|cors.*wildcard.*\*)`)
	reMisconfigJSONOnly   = regexp.MustCompile(`(?i)content-type\s*:\s*application/json\b|api-only json`)
	reInfoLeakSignal      = regexp.MustCompile(`(?i)(stack trace|traceback|aws_secret_access_key|private key|\[redacted_secret\]|\[redacted\]|secret_pattern_match|internal_ip|database connection string|x-powered-by.*version|exposed config|\.env)`)
	reInfoPublicNote      = regexp.MustCompile(`(?i)(generic public metadata|intended for disclosure|synthetic non-secret fixture)`)
)

func resolveSupportedClass(entry *vulnintel.VulnerabilityEntry) string {
	if entry == nil {
		return "unsupported"
	}
	vid := strings.ToUpper(strings.TrimSpace(entry.VulnerabilityID))
	switch vid {
	case "VULN-WEB-XSS", "VULN-CLI-REFLECTED_XSS", "VULN-CLI-STORED_XSS", "VULN-CLI-DOM_XSS":
		return "xss"
	case "VULN-WEB-SQLI":
		return "sqli"
	case "VULN-WEB-SSRF", "VULN-CLD-METADATA":
		return "ssrf"
	case "VULN-API-BROKEN_AUTH", "VULN-AUTH-BYPASS", "VULN-AUTH-JWT":
		return "broken_auth"
	case "VULN-API-BOLA", "VULN-API-BFLA", "VULN-AUTH-PRIVESC", "VULN-AUTH-PRIVESC_HORIZ", "VULN-AUTH-PRIVESC_VERT", "VULN-AUTH-IMPROPER_AC":
		return "broken_access_control"
	case "VULN-WEB-MISCONFIG", "VULN-SRV-SERVICE_CONFIG", "VULN-CLI-CSP":
		return "security_misconfiguration"
	case "VULN-WEB-INFO_EXPOSURE", "VULN-API-EXCESSIVE_DATA", "VULN-SRC-HARDCODED_SECRET":
		return "sensitive_info_exposure"
	}
	for _, w := range entry.WeaknessIdentifiers {
		switch strings.ToUpper(strings.TrimSpace(w.Identifier)) {
		case "CWE-79":
			return "xss"
		case "CWE-89":
			return "sqli"
		case "CWE-918":
			return "ssrf"
		case "CWE-287", "CWE-347":
			return "broken_auth"
		case "CWE-639", "CWE-862", "CWE-863", "CWE-269", "CWE-284":
			return "broken_access_control"
		case "CWE-16", "CWE-693":
			return "security_misconfiguration"
		case "CWE-200", "CWE-798":
			return "sensitive_info_exposure"
		}
	}
	return "unsupported"
}

func validateArtifactsIntegrity(in []EvidenceArtifact) ([]EvidenceArtifact, bool, bool, []string) {
	out := make([]EvidenceArtifact, 0, len(in))
	allValid := len(in) > 0
	anyTampered := false
	var notes []string
	for _, a := range in {
		cp := a
		digest := strings.ToLower(strings.TrimSpace(a.DigestSHA256))
		cp.DigestSHA256 = digest
		cp.ExpectedDigest = strings.ToLower(strings.TrimSpace(a.ExpectedDigest))
		cp.FileName = evidence.RedactText(a.FileName)
		cp.Source = evidence.RedactText(a.Source)
		switch {
		case strings.TrimSpace(a.EvidenceID) == "":
			cp.IntegrityOK = false
			cp.IntegrityNote = "missing evidence_id"
			allValid = false
			notes = append(notes, cp.IntegrityNote)
		case a.SizeBytes <= 0:
			cp.IntegrityOK = false
			cp.IntegrityNote = fmt.Sprintf("evidence %s is empty (size_bytes=%d)", a.EvidenceID, a.SizeBytes)
			allValid = false
			notes = append(notes, cp.IntegrityNote)
		case !reSHA256Hex.MatchString(digest):
			cp.IntegrityOK = false
			cp.IntegrityNote = fmt.Sprintf("evidence %s has invalid SHA-256 digest", a.EvidenceID)
			allValid = false
			anyTampered = true
			notes = append(notes, cp.IntegrityNote)
		case cp.ExpectedDigest != "" && cp.ExpectedDigest != digest:
			cp.IntegrityOK = false
			cp.IntegrityNote = fmt.Sprintf("evidence %s digest mismatch (tampered artifact)", a.EvidenceID)
			allValid = false
			anyTampered = true
			notes = append(notes, cp.IntegrityNote)
		default:
			cp.IntegrityOK = true
			cp.IntegrityNote = "sha256_verified"
		}
		out = append(out, cp)
	}
	return out, allValid, anyTampered, notes
}

func computeRepro(attempts, succeeded int) ReproducibilityState {
	if attempts <= 0 {
		return ReproNotTested
	}
	if succeeded >= 2 || (attempts == 1 && succeeded == 1) {
		return ReproProven
	}
	if succeeded > 0 {
		return ReproPartial
	}
	return ReproNotProven
}

func severityBasis(ef EnrichedFinding, entry *vulnintel.VulnerabilityEntry) string {
	rawSev := strings.TrimSpace(ef.RawFinding.Severity)
	if entry != nil && entry.SeverityGuidance.DefaultSeverity != "" {
		return fmt.Sprintf("scanner=%s; registry_default=%s; registry_max=%s", rawSev, entry.SeverityGuidance.DefaultSeverity, entry.SeverityGuidance.MaxSeverity)
	}
	return fmt.Sprintf("scanner=%s; registry_guidance=unmapped", rawSev)
}

type classEval struct {
	validatorName string
	matched       bool
	contradicted  bool
	concrete      bool
	summary       string
	limitations   []string
	present       []string
	missing       []string
}

func evalXSSProof(ef EnrichedFinding, entry *vulnintel.VulnerabilityEntry, combined string) classEval {
	ev := classEval{validatorName: "poi_xss_v1"}
	if contra, reason := detectEvidenceContradiction(ef, entry); contra {
		ev.contradicted = true
		ev.summary = "XSS evidence contradicts executable script context: " + reason
		ev.limitations = append(ev.limitations, reason)
		ev.missing = append(ev.missing, "unescaped_executable_browser_context")
		return ev
	}
	lower := strings.ToLower(combined)
	hasActive := reUnescapedActiveTag.MatchString(combined) ||
		reInlineEventHandler.MatchString(combined) ||
		reExecutableJSURI.MatchString(combined) ||
		reDOMSink.MatchString(combined) ||
		strings.Contains(ef.RawFinding.EvidenceSnippet, `"><`) ||
		strings.Contains(ef.RawFinding.EvidenceSnippet, `'><`)
	hasObservedExec := hasActive && (strings.Contains(lower, "executed") || strings.Contains(lower, "dom") || strings.Contains(lower, "unescaped") || strings.Contains(lower, "browser") || strings.Contains(lower, "alert("))
	if hasActive {
		ev.matched = true
		ev.present = append(ev.present, "executable_xss_signal")
		if hasObservedExec {
			ev.concrete = true
			ev.present = append(ev.present, "observed_script_or_dom_context")
			ev.summary = "Non-destructive evidence demonstrates unescaped executable XSS context."
		} else {
			ev.missing = append(ev.missing, "observed_browser_execution_marker")
			ev.limitations = append(ev.limitations, "active reflection signal found without controlled browser execution proof")
			ev.summary = "Partial XSS signal observed; requires controlled browser/DOM confirmation."
		}
		return ev
	}
	ev.missing = append(ev.missing, "executable_xss_signal")
	ev.limitations = append(ev.limitations, "no unescaped executable HTML/event/URI/DOM sink observed")
	ev.summary = "Insufficient XSS technical proof beyond scanner metadata."
	return ev
}

func evalSQLiProof(combined string) classEval {
	ev := classEval{validatorName: "poi_sqli_v1"}
	if reSQLiSafeParam.MatchString(combined) && !reSQLiErrorSignal.MatchString(combined) {
		ev.contradicted = true
		ev.summary = "Evidence indicates parameterized query handling contradicting SQL injection."
		ev.missing = append(ev.missing, "non_destructive_sql_anomaly_proof")
		return ev
	}
	if reSQLiErrorSignal.MatchString(combined) {
		ev.matched = true
		ev.concrete = true
		ev.present = append(ev.present, "non_destructive_sql_behavior_delta")
		ev.summary = "Non-destructive SQL error/boolean/time anomaly observed (no data exfiltration performed)."
		return ev
	}
	ev.missing = append(ev.missing, "non_destructive_sql_behavior_delta")
	ev.limitations = append(ev.limitations, "title or generic HTTP status alone does not substantiate SQL injection")
	ev.summary = "Insufficient SQLi technical proof."
	return ev
}

func evalSSRFProof(combined string) classEval {
	ev := classEval{validatorName: "poi_ssrf_v1"}
	if reSSRFBlockedSignal.MatchString(combined) && !reSSRFCallbackSignal.MatchString(combined) {
		ev.contradicted = true
		ev.summary = "Evidence indicates egress was blocked or client-side redirect only."
		ev.missing = append(ev.missing, "controlled_server_side_fetch_callback")
		return ev
	}
	if reSSRFCallbackSignal.MatchString(combined) {
		ev.matched = true
		ev.concrete = true
		ev.present = append(ev.present, "controlled_ssrf_callback_or_response")
		ev.summary = "Controlled non-destructive server-side fetch canary observed within authorized scope."
		return ev
	}
	ev.missing = append(ev.missing, "controlled_ssrf_callback_or_response")
	ev.limitations = append(ev.limitations, "no authorized OOB canary or loopback fetch delta observed")
	ev.summary = "Insufficient SSRF technical proof."
	return ev
}

func evalBrokenAuthProof(combined string) classEval {
	ev := classEval{validatorName: "poi_broken_auth_v1"}
	if reAuthPublicNote.MatchString(combined) && !reAuthBypassSignal.MatchString(combined) {
		ev.contradicted = true
		ev.summary = "Endpoint appears intentionally public or properly returned 401."
		ev.missing = append(ev.missing, "protected_endpoint_auth_bypass_proof")
		return ev
	}
	if reAuthBypassSignal.MatchString(combined) {
		ev.matched = true
		ev.concrete = true
		ev.present = append(ev.present, "unauthenticated_or_invalid_token_access_proof")
		ev.summary = "Protected endpoint accepted unauthenticated, expired, or invalid credentials."
		return ev
	}
	ev.missing = append(ev.missing, "unauthenticated_or_invalid_token_access_proof")
	ev.limitations = append(ev.limitations, "login form or auth surface alone does not prove broken authentication")
	ev.summary = "Insufficient broken authentication technical proof."
	return ev
}

func evalBrokenAccessControlProof(combined string) classEval {
	ev := classEval{validatorName: "poi_broken_access_control_v1"}
	if reBACDeniedNote.MatchString(combined) && !reBACSignal.MatchString(combined) {
		ev.contradicted = true
		ev.summary = "Access control properly denied request or only single-user evidence provided."
		ev.missing = append(ev.missing, "cross_identity_or_cross_role_access_delta")
		return ev
	}
	if reBACSignal.MatchString(combined) {
		ev.matched = true
		ev.concrete = true
		ev.present = append(ev.present, "cross_identity_or_cross_role_access_delta")
		ev.summary = "Controlled cross-identity or cross-role non-destructive access control bypass observed."
		return ev
	}
	ev.missing = append(ev.missing, "cross_identity_or_cross_role_access_delta")
	ev.limitations = append(ev.limitations, "two-identity comparison (expected 403 vs observed 200) is required")
	ev.summary = "Insufficient broken access control technical proof."
	return ev
}

func evalMisconfigProof(combined string) classEval {
	ev := classEval{validatorName: "poi_misconfig_v1"}
	if reMisconfigJSONOnly.MatchString(combined) && strings.Contains(strings.ToLower(combined), "csp") && !reHTMLContentType.MatchString(combined) {
		ev.contradicted = true
		ev.summary = "CSP finding targets API-only JSON endpoint that serves no HTML."
		ev.missing = append(ev.missing, "applicable_html_endpoint_header_evidence")
		return ev
	}
	if reMisconfigHeaderBad.MatchString(combined) {
		ev.matched = true
		ev.concrete = true
		ev.present = append(ev.present, "captured_insecure_header_or_config")
		ev.summary = "Captured HTTP response or configuration confirms insecure default or missing hardening header."
		return ev
	}
	ev.missing = append(ev.missing, "captured_insecure_header_or_config")
	ev.limitations = append(ev.limitations, "raw HTTP response header or config capture required")
	ev.summary = "Insufficient security misconfiguration proof."
	return ev
}

func evalInfoExposureProof(combined string) classEval {
	ev := classEval{validatorName: "poi_info_exposure_v1"}
	if reInfoPublicNote.MatchString(combined) && !reInfoLeakSignal.MatchString(combined) {
		ev.contradicted = true
		ev.summary = "Disclosed data appears intentionally public or synthetic non-secret fixture."
		ev.missing = append(ev.missing, "redacted_sensitive_disclosure_marker")
		return ev
	}
	if reInfoLeakSignal.MatchString(combined) {
		ev.matched = true
		ev.concrete = true
		ev.present = append(ev.present, "redacted_sensitive_disclosure_marker")
		ev.summary = "Redacted evidence confirms exposure of sensitive internal metadata, stack trace, or secret pattern."
		return ev
	}
	ev.missing = append(ev.missing, "redacted_sensitive_disclosure_marker")
	ev.limitations = append(ev.limitations, "no redacted sensitive disclosure marker observed in captured evidence")
	ev.summary = "Insufficient sensitive information exposure proof."
	return ev
}

// AssessProofOfImpact evaluates Stage 3 technical evidence deterministically without mutating
// raw scanner findings, calling LLMs, performing destructive actions, or confirming vulnerabilities.
func AssessProofOfImpact(reg *vulnintel.Registry, req ProofOfImpactRequest) (ProofOfImpactReport, error) {
	if reg == nil {
		return ProofOfImpactReport{}, ErrNilVulnIntelRegistry
	}
	if isForbiddenConfirmer(req.ValidatorActor) {
		return ProofOfImpactReport{}, fmt.Errorf("%w: actor %q cannot perform Stage 3 Proof of Impact assessment", ErrLLMCannotConfirm, req.ValidatorActor)
	}
	if strings.TrimSpace(req.ProjectID) == "" || !strings.EqualFold(strings.TrimSpace(req.ProjectID), strings.TrimSpace(req.Finding.RawFinding.ProjectID)) {
		return ProofOfImpactReport{}, fmt.Errorf("%w: cross-tenant project_id mismatch", ErrPolicyDenied)
	}
	mode := req.ValidationMode
	if mode == "" {
		mode = ValidationModePassive
	}
	if mode == ValidationModeAuthorizedLab {
		if !req.AuthorizedScopeVerified || !req.ApprovalVerified || !req.NonDestructiveOnly {
			return ProofOfImpactReport{}, fmt.Errorf("%w: active validation requires verified scope, approval, and non_destructive_only=true", ErrPolicyDenied)
		}
		if req.PolicyDecision != nil {
			if strings.TrimSpace(req.PolicyDecision.ApprovalID) == "" || !req.PolicyDecision.ProxyOnly || !sha256HexRe.MatchString(strings.ToLower(strings.TrimSpace(req.PolicyDecision.PlanHash))) {
				return ProofOfImpactReport{}, fmt.Errorf("%w: policy decision missing valid approval binding or proxy_only enforcement", ErrApprovalInvalid)
			}
			if !req.PolicyDecision.ActiveScanPermitted && req.PolicyDecision.Mode == ModeSafeValidation {
				return ProofOfImpactReport{}, fmt.Errorf("%w: cannot escalate SAFE_VALIDATION policy into active lab validation", ErrPolicyDenied)
			}
		}
	} else if mode != ValidationModePassive {
		return ProofOfImpactReport{}, fmt.Errorf("%w: unsupported validation_mode %q", ErrInvalidAssessmentOp, mode)
	}
	if req.RawFindingIntegrity == DigestIntegrityUnknownVersion {
		return ProofOfImpactReport{}, fmt.Errorf("%w: unknown raw finding digest version", ErrUnknownDigestVersion)
	}
	if req.RawFindingIntegrity == DigestIntegrityMismatch {
		return ProofOfImpactReport{}, fmt.Errorf("%w: raw finding digest mismatch blocks Stage 3 assessment", ErrRawFindingDigestMismatch)
	}

	now := req.AssessedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var matchedEntry *vulnintel.VulnerabilityEntry
	if req.Finding.RegistryClassification.Matched && req.Finding.RegistryClassification.VulnerabilityID != "" {
		if e, ok := reg.Get(req.Finding.RegistryClassification.VulnerabilityID); ok {
			matchedEntry = &e
		}
	}
	vulnClass := resolveSupportedClass(matchedEntry)
	artifacts, allArtifactsOK, anyTampered, artNotes := validateArtifactsIntegrity(req.Artifacts)
	repro := computeRepro(req.ReproAttempts, req.ReproSucceeded)

	expected := evidence.RedactText(strings.TrimSpace(req.ExpectedBehavior))
	observed := evidence.RedactText(strings.TrimSpace(req.ObservedBehavior))
	if observed == "" {
		observed = evidence.RedactText(strings.TrimSpace(req.Finding.RawFinding.EvidenceSnippet))
	}
	behaviorDelta := expected != "" && observed != "" && !strings.EqualFold(expected, observed)

	report := ProofOfImpactReport{
		FindingID:            req.FindingID,
		ProjectID:            req.ProjectID,
		SourceTable:          req.SourceTable,
		TaxonomyVersion:      vulnintel.TaxonomyVersion,
		VulnerabilityClass:   vulnClass,
		AffectedComponent:    evidence.RedactText(req.Finding.RawFinding.AffectedAsset),
		ValidationMode:       mode,
		RawFindingIntegrity:  req.RawFindingIntegrity,
		EvidenceProvenance:   artifacts,
		Reproducibility:      repro,
		ReproAttempts:        req.ReproAttempts,
		ReproSucceeded:       req.ReproSucceeded,
		Behavior:             BehaviorComparison{ExpectedBehavior: expected, ObservedBehavior: observed, DeltaObserved: behaviorDelta},
		ValidatorActor:       strings.TrimSpace(req.ValidatorActor),
		RequiresHumanConfirm: true,
		AssessedAt:           now,
	}
	if matchedEntry != nil {
		report.VulnerabilityID = matchedEntry.VulnerabilityID
		report.Impact.Categories = matchedEntry.ImpactCategories
	}
	report.Impact.SeverityBasis = severityBasis(req.Finding, matchedEntry)
	report.Limitations = append(report.Limitations, artNotes...)

	// Track universal evidence completeness dimensions.
	var present, missing []string
	if len(artifacts) > 0 {
		present = append(present, "evidence_artifacts")
	} else {
		missing = append(missing, "evidence_artifacts")
	}
	if allArtifactsOK {
		present = append(present, "artifact_integrity_sha256")
	} else {
		missing = append(missing, "artifact_integrity_sha256")
	}
	if req.RawFindingIntegrity == DigestIntegrityMatch {
		present = append(present, "raw_finding_integrity_match")
	} else {
		missing = append(missing, "raw_finding_integrity_match")
	}
	if repro == ReproProven {
		present = append(present, "reproducibility_proven")
	} else {
		missing = append(missing, "reproducibility_proven")
	}
	if behaviorDelta {
		present = append(present, "expected_vs_observed_delta")
	} else {
		missing = append(missing, "expected_vs_observed_delta")
	}

	// Hard fail-closed gates before class validator evaluation.
	if len(artifacts) == 0 {
		report.ValidatorName = "poi_gate_no_evidence"
		report.Decision = ImpactDecisionInsufficient
		report.TargetEvidenceStage = StageEvidenceInsufficient
		report.Confidence = "Insufficient"
		report.Impact.Summary = "No linked evidence artifacts available to assess security impact."
		report.Completeness = CompletenessScore{Score: float64(len(present)) / float64(len(present)+len(missing)), Present: present, Missing: missing}
		report.Limitations = append(report.Limitations, "scanner alert alone cannot establish technical evidence")
		return report, nil
	}
	if anyTampered {
		report.ValidatorName = "poi_gate_integrity_failed"
		report.Decision = ImpactDecisionNeedsValidation
		report.TargetEvidenceStage = StageEvidenceInsufficient
		report.Confidence = "Insufficient"
		report.Impact.Summary = "Evidence artifact integrity failed SHA-256 verification; blocked fail-closed."
		report.Completeness = CompletenessScore{Score: float64(len(present)) / float64(len(present)+len(missing)), Present: present, Missing: missing}
		return report, nil
	}

	combined := evidence.RedactText(req.Finding.RawFinding.EvidenceSnippet + "\n" + req.Finding.RawFinding.Description + "\n" + observed)
	var eval classEval
	switch vulnClass {
	case "xss":
		eval = evalXSSProof(req.Finding, matchedEntry, combined)
	case "sqli":
		eval = evalSQLiProof(combined)
	case "ssrf":
		eval = evalSSRFProof(combined)
	case "broken_auth":
		eval = evalBrokenAuthProof(combined)
	case "broken_access_control":
		eval = evalBrokenAccessControlProof(combined)
	case "security_misconfiguration":
		eval = evalMisconfigProof(combined)
	case "sensitive_info_exposure":
		eval = evalInfoExposureProof(combined)
	default:
		report.ValidatorName = "poi_unsupported_class"
		report.Decision = ImpactDecisionNeedsValidation
		report.TargetEvidenceStage = StageEvidenceInsufficient
		report.Confidence = "Insufficient"
		report.Impact.Summary = "No deterministic Proof of Impact validator is implemented for this vulnerability class."
		report.Limitations = append(report.Limitations, "unsupported_validator_class")
		missing = append(missing, "supported_class_validator")
		report.Completeness = CompletenessScore{Score: float64(len(present)) / float64(len(present)+len(missing)), Present: present, Missing: missing}
		return report, nil
	}

	present = append(present, eval.present...)
	missing = append(missing, eval.missing...)
	report.ValidatorName = eval.validatorName
	report.Impact.Summary = evidence.RedactText(eval.summary)
	report.Impact.ConcreteImpactDemonstrated = eval.concrete
	report.Limitations = append(report.Limitations, eval.limitations...)
	total := len(present) + len(missing)
	score := 0.0
	if total > 0 {
		score = float64(len(present)) / float64(total)
	}
	report.Completeness = CompletenessScore{Score: score, Present: present, Missing: missing}

	switch {
	case eval.contradicted:
		report.Decision = ImpactDecisionFalsePositiveCandidate
		report.TargetEvidenceStage = StageEvidenceInsufficient
		report.Confidence = "Low"
		report.Impact.ConcreteImpactDemonstrated = false
		report.Limitations = append(report.Limitations, "human reviewer must decide whether to mark FALSE_POSITIVE")
	case eval.concrete && allArtifactsOK && req.RawFindingIntegrity == DigestIntegrityMatch && repro == ReproProven && behaviorDelta:
		report.Decision = ImpactDecisionValidated
		report.TargetEvidenceStage = StageEvidenceValidated
		report.Confidence = "High"
	case eval.matched && allArtifactsOK:
		report.Decision = ImpactDecisionPartial
		report.TargetEvidenceStage = StageEvidencePartial
		report.Confidence = "Medium"
		if repro != ReproProven {
			report.Limitations = append(report.Limitations, "reproducibility not yet proven")
		}
		if !behaviorDelta {
			report.Limitations = append(report.Limitations, "expected vs observed behavior delta missing")
		}
	default:
		report.Decision = ImpactDecisionNeedsValidation
		report.TargetEvidenceStage = StageEvidenceInsufficient
		report.Confidence = "Insufficient"
	}

	return report, nil
}
