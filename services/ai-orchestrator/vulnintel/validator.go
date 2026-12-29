package vulnintel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/sentriq/sentriq/services/ai-orchestrator/prompts"
)

var (
	vulnIDRe      = regexp.MustCompile(`^VULN-[A-Z0-9_]+-[A-Z0-9_]+$`)
	semverRe      = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)
	cweRe         = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}$`)
	cveRe         = regexp.MustCompile(`^CVE-(1999|20[0-9]{2})-[0-9]{4,7}$`)
	capecRe       = regexp.MustCompile(`^CAPEC-[1-9][0-9]{0,4}$`)
	owaspWebRe    = regexp.MustCompile(`^A(0[1-9]|10):20(17|21|25)$`)
	owaspAPIRe    = regexp.MustCompile(`^API([1-9]|10):20(19|23)$`)
	owaspWSTGRe   = regexp.MustCompile(`^WSTG-[A-Z]{4}-[0-9]{2}$`)
	owaspASVSRe   = regexp.MustCompile(`^ASVS-[0-9]+(\.[0-9]+)*$`)
	mitreAttackRe = regexp.MustCompile(`^(T[0-9]{4}(\.[0-9]{3})?|TA[0-9]{4})$`)

	validDomains = map[DomainID]struct{}{
		DomainWebApplication:        {},
		DomainAPISecurity:           {},
		DomainAuthAuthz:             {},
		DomainBusinessLogic:         {},
		DomainServerSide:            {},
		DomainClientSide:            {},
		DomainCloudInfrastructure:   {},
		DomainNetworkSecurity:       {},
		DomainDependencySupplyChain: {},
		DomainSourceCodeConfig:      {},
	}

	validStatuses = map[ImplementationStatus]struct{}{
		StatusDocumented:            {},
		StatusDetectionSupported:    {},
		StatusValidationDesigned:    {},
		StatusValidationImplemented: {},
		StatusValidationVerified:    {},
		StatusUnsupported:           {},
	}

	validImpacts = map[ImpactCategory]struct{}{
		ImpactConfidentiality: {},
		ImpactIntegrity:       {},
		ImpactAvailability:    {},
		ImpactAuthentication:  {},
		ImpactAuthorization:   {},
		ImpactBusiness:        {},
	}

	severityRank = map[SeverityLevel]int{
		SeverityInformational: 1,
		SeverityLow:           2,
		SeverityMedium:        3,
		SeverityHigh:          4,
		SeverityCritical:      5,
	}
)

// SanitizeExternalText removes unsafe control characters and neutralizes prompt-injection
// closing delimiters before any external vulnerability description enters an LLM prompt.
func SanitizeExternalText(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	return prompts.WrapUntrustedData(strings.TrimSpace(b.String()))
}

// ValidateCompatibility checks major-version compatibility between record and active TaxonomyVersion.
func ValidateCompatibility(version string) error {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return fmt.Errorf("%w: invalid semver %q", ErrIncompatibleVersion, version)
	}
	active := semverRe.FindStringSubmatch(TaxonomyVersion)
	if active == nil || m[1] != active[1] {
		return fmt.Errorf("%w: version %q incompatible with active %s", ErrIncompatibleVersion, version, TaxonomyVersion)
	}
	return nil
}

// ValidateFrameworkMapping verifies identifier syntax, relationship semantics, and provenance.
// Rejects conflating frameworks (e.g., CWE mapped as INSTANCE_CVE or ATT&CK mapped as WEAKNESS_CLASS).
func ValidateFrameworkMapping(m FrameworkMapping) error {
	if m.ReviewStatus == ReviewStatusUnmapped {
		if m.Relation != RelationUnmapped {
			return fmt.Errorf("%w: UNMAPPED review_status requires relation UNMAPPED", ErrInvalidRelation)
		}
		if strings.TrimSpace(m.Provenance) == "" {
			return fmt.Errorf("%w: provenance required for mapping %q", ErrInvalidFrameworkID, m.Identifier)
		}
		return nil
	}
	id := strings.TrimSpace(m.Identifier)
	if id == "" || strings.TrimSpace(m.Provenance) == "" {
		return fmt.Errorf("%w: identifier and provenance are required", ErrInvalidFrameworkID)
	}
	switch m.Framework {
	case FrameworkCWE:
		if !cweRe.MatchString(id) {
			return fmt.Errorf("%w: malformed CWE identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationWeaknessClass {
			return fmt.Errorf("%w: CWE %q must use WEAKNESS_CLASS, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkCVE:
		if !cveRe.MatchString(id) {
			return fmt.Errorf("%w: malformed CVE identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationInstanceCVE {
			return fmt.Errorf("%w: CVE %q must use INSTANCE_CVE, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkCAPEC:
		if !capecRe.MatchString(id) {
			return fmt.Errorf("%w: malformed CAPEC identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationAttackPattern {
			return fmt.Errorf("%w: CAPEC %q must use ATTACK_PATTERN, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkOWASPTop10:
		if !owaspWebRe.MatchString(id) {
			return fmt.Errorf("%w: malformed OWASP Top 10 identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationRiskCategory {
			return fmt.Errorf("%w: OWASP Top 10 %q must use RISK_CATEGORY, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkOWASPAPITop10:
		if !owaspAPIRe.MatchString(id) {
			return fmt.Errorf("%w: malformed OWASP API Top 10 identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationRiskCategory {
			return fmt.Errorf("%w: OWASP API Top 10 %q must use RISK_CATEGORY, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkOWASPWSTG:
		if !owaspWSTGRe.MatchString(id) {
			return fmt.Errorf("%w: malformed OWASP WSTG identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationTestingGuide {
			return fmt.Errorf("%w: OWASP WSTG %q must use TESTING_GUIDE, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkOWASPASVS:
		if !owaspASVSRe.MatchString(id) {
			return fmt.Errorf("%w: malformed OWASP ASVS identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationVerificationReq {
			return fmt.Errorf("%w: OWASP ASVS %q must use VERIFICATION_REQ, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkMITREATTACK:
		if !mitreAttackRe.MatchString(id) {
			return fmt.Errorf("%w: malformed MITRE ATT&CK identifier %q", ErrInvalidFrameworkID, id)
		}
		if m.Relation != RelationAdversaryTechnique {
			return fmt.Errorf("%w: MITRE ATT&CK %q must use ADVERSARY_TECHNIQUE, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkCloudSecurity:
		if m.Relation != RelationCloudControl {
			return fmt.Errorf("%w: CLOUD_SECURITY %q must use CLOUD_CONTROL, got %s", ErrInvalidRelation, id, m.Relation)
		}
	case FrameworkNetworkSecurity:
		if m.Relation != RelationNetworkControl {
			return fmt.Errorf("%w: NETWORK_SECURITY %q must use NETWORK_CONTROL, got %s", ErrInvalidRelation, id, m.Relation)
		}
	default:
		return fmt.Errorf("%w: unknown framework %q", ErrInvalidFrameworkID, m.Framework)
	}
	return nil
}

// ValidateEntry strictly validates a VulnerabilityEntry against schema, taxonomy, and honesty invariants.
func ValidateEntry(e VulnerabilityEntry) error {
	id := strings.TrimSpace(e.VulnerabilityID)
	if !vulnIDRe.MatchString(id) {
		return fmt.Errorf("%w: invalid vulnerability_id %q", ErrInvalidEntry, e.VulnerabilityID)
	}
	if len(strings.TrimSpace(e.Name)) < 3 || len(strings.TrimSpace(e.Description)) < 10 {
		return fmt.Errorf("%w: %s requires name (>=3 chars) and description (>=10 chars)", ErrInvalidEntry, id)
	}
	if _, ok := validDomains[e.Domain]; !ok {
		return fmt.Errorf("%w: unknown domain %q on %s", ErrInvalidEntry, e.Domain, id)
	}
	if _, ok := validStatuses[e.ImplementationStatus]; !ok {
		return fmt.Errorf("%w: invalid implementation_status %q on %s", ErrInvalidStatus, e.ImplementationStatus, id)
	}
	if err := ValidateCompatibility(e.TaxonomyVersion); err != nil {
		return err
	}

	defRank, okDef := severityRank[e.SeverityGuidance.DefaultSeverity]
	maxRank, okMax := severityRank[e.SeverityGuidance.MaxSeverity]
	if !okDef || !okMax || maxRank < defRank {
		return fmt.Errorf("%w: %s default=%q max=%q", ErrInvalidSeverity, id, e.SeverityGuidance.DefaultSeverity, e.SeverityGuidance.MaxSeverity)
	}
	for _, imp := range e.ImpactCategories {
		if _, ok := validImpacts[imp]; !ok {
			return fmt.Errorf("%w: unknown impact category %q on %s", ErrInvalidEntry, imp, id)
		}
	}
	if len(e.RemediationGuidance) == 0 {
		return fmt.Errorf("%w: %s requires at least one remediation recommendation", ErrInvalidEntry, id)
	}

	allMaps := [][]FrameworkMapping{
		e.WeaknessIdentifiers, e.CVEIdentifiers, e.CAPECIdentifiers,
		e.OWASPMappings, e.AttackTechniqueMappings,
	}
	for _, slice := range allMaps {
		for _, m := range slice {
			if err := ValidateFrameworkMapping(m); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
		}
	}

	// Honesty invariant: claiming VALIDATION_IMPLEMENTED or VALIDATION_VERIFIED requires
	// concrete validation methods, criteria, and expected evidence.
	if e.ImplementationStatus == StatusValidationImplemented || e.ImplementationStatus == StatusValidationVerified {
		if len(e.ExpectedEvidence) == 0 {
			return fmt.Errorf("%w: %s status %s requires expected_evidence", ErrMissingEvidence, id, e.ImplementationStatus)
		}
		hasSupported := false
		for _, vm := range e.ValidationMethods {
			if vm.Supported {
				hasSupported = true
				if len(vm.PositiveCriteria) == 0 || len(vm.NegativeCriteria) == 0 || len(vm.InconclusiveConditions) == 0 || len(vm.RequiredEvidence) == 0 {
					return fmt.Errorf("%w: %s validation method %s missing confirmation/evidence criteria", ErrMissingEvidence, id, vm.MethodID)
				}
			}
		}
		if !hasSupported {
			return fmt.Errorf("%w: %s status %s requires at least one supported validation method", ErrInvalidStatus, id, e.ImplementationStatus)
		}
	}
	if e.ImplementationStatus == StatusDocumented || e.ImplementationStatus == StatusUnsupported {
		for _, vm := range e.ValidationMethods {
			if vm.Supported {
				return fmt.Errorf("%w: %s status %s cannot claim supported validation method %q", ErrInvalidStatus, id, e.ImplementationStatus, vm.MethodID)
			}
		}
	}
	return nil
}

// ParseEntryStrict decodes an untrusted JSON intelligence record fail-closed (DisallowUnknownFields).
func ParseEntryStrict(raw []byte) (VulnerabilityEntry, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return VulnerabilityEntry{}, fmt.Errorf("%w: input must be a single JSON object", ErrInvalidEntry)
	}
	var entry VulnerabilityEntry
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entry); err != nil {
		return VulnerabilityEntry{}, fmt.Errorf("%w: %v", ErrInvalidEntry, err)
	}
	if dec.More() {
		return VulnerabilityEntry{}, fmt.Errorf("%w: unexpected trailing content", ErrInvalidEntry)
	}
	if err := ValidateEntry(entry); err != nil {
		return VulnerabilityEntry{}, err
	}
	return entry, nil
}

// VerifyLLMClaimedIdentifiers deterministically rejects any framework identifier claimed by an LLM
// that is either malformed or absent from the verified registry entry.
func VerifyLLMClaimedIdentifiers(entry VulnerabilityEntry, claimedIDs []string) error {
	allowed := make(map[string]struct{})
	addSlice := func(ms []FrameworkMapping) {
		for _, m := range ms {
			if m.ReviewStatus == ReviewVerified {
				allowed[strings.ToUpper(strings.TrimSpace(m.Identifier))] = struct{}{}
			}
		}
	}
	addSlice(entry.WeaknessIdentifiers)
	addSlice(entry.CVEIdentifiers)
	addSlice(entry.CAPECIdentifiers)
	addSlice(entry.OWASPMappings)
	addSlice(entry.AttackTechniqueMappings)

	for _, raw := range claimedIDs {
		norm := strings.ToUpper(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		if _, ok := allowed[norm]; !ok {
			return fmt.Errorf("%w: %q is not a verified mapping for %s", ErrFabricatedIdentifier, raw, entry.VulnerabilityID)
		}
	}
	return nil
}
