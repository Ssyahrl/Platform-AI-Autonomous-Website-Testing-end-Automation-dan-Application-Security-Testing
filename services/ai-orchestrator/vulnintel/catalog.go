package vulnintel

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

const baselineReviewDate = "2026-12-22"

// Registry is an extensible, concurrency-safe Vulnerability Intelligence catalog.
// New vulnerability classes can be registered without modifying the AI Orchestrator.
type Registry struct {
	mu       sync.RWMutex
	entries  map[string]VulnerabilityEntry
	byName   map[string]string
	byCWE    map[string][]string
	byOWASP  map[string][]string
	byDomain map[DomainID][]string
}

// NewDefaultRegistry returns a Registry seeded with baseline classes across all 10 domains (A–J).
// Statuses honestly distinguish DOCUMENTED / DETECTION_SUPPORTED / UNSUPPORTED — no class falsely
// claims VALIDATION_IMPLEMENTED or VALIDATION_VERIFIED.
func NewDefaultRegistry() (*Registry, error) {
	r := &Registry{
		entries:  make(map[string]VulnerabilityEntry, 80),
		byName:   make(map[string]string, 80),
		byCWE:    make(map[string][]string, 64),
		byOWASP:  make(map[string][]string, 32),
		byDomain: make(map[DomainID][]string, 10),
	}
	for _, e := range defaultEntries() {
		if err := r.Register(e); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register validates and inserts a new vulnerability intelligence record.
// Rejects duplicates (by vulnerability_id or normalized canonical name), invalid frameworks,
// incompatible versions, and dishonest implementation claims.
func (r *Registry) Register(e VulnerabilityEntry) error {
	if err := ValidateEntry(e); err != nil {
		return err
	}
	id := strings.TrimSpace(e.VulnerabilityID)
	normName := strings.Join(strings.Fields(strings.ToLower(e.Name)), " ")

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[id]; exists {
		return fmt.Errorf("%w: id %q already registered", ErrDuplicateEntry, id)
	}
	if prevID, exists := r.byName[normName]; exists {
		return fmt.Errorf("%w: name %q collides with %s", ErrDuplicateEntry, e.Name, prevID)
	}
	cp := cloneEntry(e)
	r.entries[id] = cp
	r.byName[normName] = id
	r.byDomain[cp.Domain] = append(r.byDomain[cp.Domain], id)
	for _, m := range cp.WeaknessIdentifiers {
		if m.ReviewStatus == ReviewVerified {
			key := strings.ToUpper(strings.TrimSpace(m.Identifier))
			r.byCWE[key] = append(r.byCWE[key], id)
		}
	}
	for _, m := range cp.OWASPMappings {
		if m.ReviewStatus == ReviewVerified {
			key := strings.ToUpper(strings.TrimSpace(m.Identifier))
			r.byOWASP[key] = append(r.byOWASP[key], id)
		}
	}
	return nil
}

// Get returns a defensive copy of the entry for id.
func (r *Registry) Get(id string) (VulnerabilityEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[strings.TrimSpace(id)]
	if !ok {
		return VulnerabilityEntry{}, false
	}
	return cloneEntry(e), true
}

// List returns all registered entries sorted deterministically by VulnerabilityID.
func (r *Registry) List() []VulnerabilityEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]VulnerabilityEntry, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, cloneEntry(e))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VulnerabilityID < out[j].VulnerabilityID })
	return out
}

// LookupByCWE returns entries mapped to a verified CWE identifier.
func (r *Registry) LookupByCWE(cweID string) []VulnerabilityEntry {
	key := strings.ToUpper(strings.TrimSpace(cweID))
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := r.byCWE[key]
	out := make([]VulnerabilityEntry, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneEntry(r.entries[id]))
	}
	return out
}

// LookupByDomain returns entries belonging to domain.
func (r *Registry) LookupByDomain(domain DomainID) []VulnerabilityEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := r.byDomain[domain]
	out := make([]VulnerabilityEntry, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneEntry(r.entries[id]))
	}
	return out
}

// StatusSummary returns counts per explicit ImplementationStatus.
func (r *Registry) StatusSummary() map[ImplementationStatus]int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	counts := map[ImplementationStatus]int{
		StatusDocumented:            0,
		StatusDetectionSupported:    0,
		StatusValidationDesigned:    0,
		StatusValidationImplemented: 0,
		StatusValidationVerified:    0,
		StatusUnsupported:           0,
	}
	for _, e := range r.entries {
		counts[e.ImplementationStatus]++
	}
	return counts
}

// ClassifyFinding deterministically maps a normalized scanner/source finding to a taxonomy entry.
// Scanner alerts NEVER auto-promote to EvalConfirmed — confirmation requires validated evidence
// and an explicit validation workflow.
func (r *Registry) ClassifyFinding(in NormalizedFindingInput) ClassificationResult {
	if in.FalsePositiveTag {
		return ClassificationResult{
			Matched: false,
			State:   EvalFalsePositive,
			Reason:  "finding explicitly tagged as false positive",
		}
	}

	var match VulnerabilityEntry
	found := false

	// 1. Prefer deterministic verified CWE match.
	for _, rawCWE := range in.CWEIDs {
		norm := strings.ToUpper(strings.TrimSpace(rawCWE))
		if norm != "" && !strings.HasPrefix(norm, "CWE-") {
			norm = "CWE-" + norm
		}
		if hits := r.LookupByCWE(norm); len(hits) > 0 {
			match = hits[0]
			found = true
			break
		}
	}
	// 2. Fall back to verified OWASP match.
	if !found {
		r.mu.RLock()
		for _, rawOW := range in.OWASPIDs {
			key := strings.ToUpper(strings.TrimSpace(rawOW))
			if ids := r.byOWASP[key]; len(ids) > 0 {
				match = cloneEntry(r.entries[ids[0]])
				found = true
				break
			}
		}
		r.mu.RUnlock()
	}
	// 3. Fall back to normalized title match against canonical entry names.
	if !found {
		normTitle := strings.Join(strings.Fields(strings.ToLower(in.Title)), " ")
		r.mu.RLock()
		for _, e := range r.entries {
			if normTitle != "" && strings.Contains(normTitle, strings.ToLower(e.Name)) {
				match = cloneEntry(e)
				found = true
				break
			}
		}
		r.mu.RUnlock()
	}

	if !found {
		return ClassificationResult{
			Matched: false,
			State:   EvalUnsupportedValidation,
			Reason:  "no verified taxonomy entry matches finding identifiers",
		}
	}

	valSupported := match.ImplementationStatus == StatusValidationImplemented || match.ImplementationStatus == StatusValidationVerified
	state := EvalSuspected
	reason := "matched known taxonomy class from detection signal; controlled validation still required before confirmation"
	if !valSupported {
		state = EvalUnsupportedValidation
		reason = fmt.Sprintf("matched %s (%s); automated confirmation validation is not implemented yet", match.VulnerabilityID, match.ImplementationStatus)
	}
	if in.HasEvidence && !valSupported {
		state = EvalSuspected
		reason = "detection evidence attached, but automated validation remains unimplemented (not promoted to CONFIRMED)"
	}
	suggestedSev := match.SeverityGuidance.DefaultSeverity
	if in.Severity != "" && severityRank[in.Severity] > 0 {
		if severityRank[in.Severity] <= severityRank[match.SeverityGuidance.MaxSeverity] {
			suggestedSev = in.Severity
		} else {
			suggestedSev = match.SeverityGuidance.MaxSeverity
		}
	}
	return ClassificationResult{
		Matched:             true,
		VulnerabilityID:     match.VulnerabilityID,
		Domain:              match.Domain,
		Implementation:      match.ImplementationStatus,
		State:               state,
		ValidationSupported: valSupported,
		SuggestedSeverity:   suggestedSev,
		RequiredEvidence:    append([]string(nil), match.ExpectedEvidence...),
		Reason:              reason,
	}
}

func cloneStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneMappings(in []FrameworkMapping) []FrameworkMapping {
	out := make([]FrameworkMapping, len(in))
	copy(out, in)
	return out
}

func cloneEntry(e VulnerabilityEntry) VulnerabilityEntry {
	cp := e
	cp.WeaknessIdentifiers = cloneMappings(e.WeaknessIdentifiers)
	cp.CVEIdentifiers = cloneMappings(e.CVEIdentifiers)
	cp.CAPECIdentifiers = cloneMappings(e.CAPECIdentifiers)
	cp.OWASPMappings = cloneMappings(e.OWASPMappings)
	cp.AttackTechniqueMappings = cloneMappings(e.AttackTechniqueMappings)
	cp.AffectedComponents = cloneStrings(e.AffectedComponents)
	cp.Prerequisites = cloneStrings(e.Prerequisites)
	det := make([]DetectionMethod, len(e.DetectionMethods))
	for i, d := range e.DetectionMethods {
		d.ScannerSources = cloneStrings(d.ScannerSources)
		det[i] = d
	}
	cp.DetectionMethods = det
	val := make([]ValidationMethod, len(e.ValidationMethods))
	for i, v := range e.ValidationMethods {
		v.AuthorizedConditions = cloneStrings(v.AuthorizedConditions)
		v.ExpectedObservations = cloneStrings(v.ExpectedObservations)
		v.PositiveCriteria = cloneStrings(v.PositiveCriteria)
		v.NegativeCriteria = cloneStrings(v.NegativeCriteria)
		v.InconclusiveConditions = cloneStrings(v.InconclusiveConditions)
		v.RequiredEvidence = cloneStrings(v.RequiredEvidence)
		val[i] = v
	}
	cp.ValidationMethods = val
	cp.RequiredTools = cloneStrings(e.RequiredTools)
	cp.RequiredPermissions = cloneStrings(e.RequiredPermissions)
	cp.RequiredTestData = cloneStrings(e.RequiredTestData)
	cp.ExpectedEvidence = cloneStrings(e.ExpectedEvidence)
	imp := make([]ImpactCategory, len(e.ImpactCategories))
	copy(imp, e.ImpactCategories)
	cp.ImpactCategories = imp
	cp.FalsePositiveIndicators = cloneStrings(e.FalsePositiveIndicators)
	cp.RemediationGuidance = cloneStrings(e.RemediationGuidance)
	cp.References = cloneStrings(e.References)
	return cp
}

// ── Concise deterministic builders for baseline entries ──────────────────────

func cweRef(code string) FrameworkMapping {
	return FrameworkMapping{Framework: FrameworkCWE, Identifier: code, Relation: RelationWeaknessClass, Provenance: "MITRE CWE", ReviewStatus: ReviewVerified}
}
func capecRef(code string) FrameworkMapping {
	return FrameworkMapping{Framework: FrameworkCAPEC, Identifier: code, Relation: RelationAttackPattern, Provenance: "MITRE CAPEC", ReviewStatus: ReviewVerified}
}
func owaspWebRef(code string) FrameworkMapping {
	return FrameworkMapping{Framework: FrameworkOWASPTop10, Identifier: code, Relation: RelationRiskCategory, Provenance: "OWASP Top 10 2021", ReviewStatus: ReviewVerified}
}
func owaspAPIRef(code string) FrameworkMapping {
	return FrameworkMapping{Framework: FrameworkOWASPAPITop10, Identifier: code, Relation: RelationRiskCategory, Provenance: "OWASP API Security Top 10 2023", ReviewStatus: ReviewVerified}
}
func wstgRef(code string) FrameworkMapping {
	return FrameworkMapping{Framework: FrameworkOWASPWSTG, Identifier: code, Relation: RelationTestingGuide, Provenance: "OWASP WSTG", ReviewStatus: ReviewVerified}
}
func reviewUnmapped(note string) FrameworkMapping {
	return FrameworkMapping{Framework: FrameworkCWE, Identifier: "UNMAPPED", Relation: RelationUnmapped, Provenance: "SENTRIQ Review Gate", ReviewStatus: ReviewStatusUnmapped, Notes: note}
}

type seedSpec struct {
	id, name, desc, sub string
	domain              DomainID
	cwe, capec, owasp   []FrameworkMapping
	impacts             []ImpactCategory
	defSev, maxSev      SeverityLevel
	status              ImplementationStatus
	signal              string
	scanners            []string
	remediation         string
	fpIndicator         string
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMappings(m []FrameworkMapping) []FrameworkMapping {
	if m == nil {
		return []FrameworkMapping{}
	}
	return m
}

func makeEntry(s seedSpec) VulnerabilityEntry {
	detSummary := "Detection signal indicator for " + s.name + " (never treated as confirmation)."
	valStrategy := "Requires authorized isolated lab verification using synthetic data and explicit approval envelope."
	scanners := nonNilStrings(s.scanners)
	return VulnerabilityEntry{
		VulnerabilityID:         s.id,
		Name:                    s.name,
		Description:             s.desc,
		Domain:                  s.domain,
		Subcategory:             s.sub,
		WeaknessIdentifiers:     nonNilMappings(s.cwe),
		CVEIdentifiers:          []FrameworkMapping{},
		CAPECIdentifiers:        nonNilMappings(s.capec),
		OWASPMappings:           nonNilMappings(s.owasp),
		AttackTechniqueMappings: []FrameworkMapping{},
		AffectedComponents:      []string{"target_component"},
		Prerequisites:           []string{"Approved assessment plan", "Authorized target scope"},
		DetectionMethods: []DetectionMethod{
			{MethodID: s.id + "_DET", SignalType: s.signal, Summary: detSummary, ScannerSources: scanners},
		},
		ValidationMethods: []ValidationMethod{
			{
				MethodID:               s.id + "_VAL",
				StrategySummary:        valStrategy,
				AuthorizedConditions:   []string{"Explicit QA approval", "Isolated environment or synthetic data"},
				ExpectedObservations:   []string{"Deterministic, reproducible observation difference"},
				PositiveCriteria:       []string{"Reproducible violation confirmed with validated evidence"},
				NegativeCriteria:       []string{"Control holds cleanly under authorized safe test"},
				InconclusiveConditions: []string{"Barrier encountered, timeout, or insufficient telemetry"},
				RequiredEvidence:       []string{"screenshot_or_http_trace", "audit_record"},
				Supported:              false, // Honestly false until concrete validator is implemented & verified.
			},
		},
		RequiredTools:       scanners,
		RequiredPermissions: []string{"approved_assessment_scope"},
		RequiredTestData:    []string{"synthetic_non_production_data"},
		ExpectedEvidence:    []string{"sanitized_scanner_or_observer_output", "sha256_verified_artifact"},
		ImpactCategories:    s.impacts,
		SeverityGuidance:    SeverityGuidance{DefaultSeverity: s.defSev, MaxSeverity: s.maxSev, Rationale: "Bounded guidance; actual severity requires demonstrated impact."},
		ConfidenceRequirements: ConfidenceRequirements{
			MinimumForDetection: "Low",
			MinimumForConfirmed: "Confirmed",
			Notes:               "Passive scanner alerts and static matches never auto-promote to Confirmed.",
		},
		FalsePositiveIndicators: []string{s.fpIndicator},
		RemediationGuidance:     []string{s.remediation},
		References:              []string{"OWASP", "MITRE CWE"},
		TaxonomyVersion:         TaxonomyVersion,
		LastReviewedAt:          baselineReviewDate,
		ImplementationStatus:    s.status,
	}
}

func defaultEntries() []VulnerabilityEntry {
	specs := []seedSpec{
		// ── A. Web Application Security ──
		{"VULN-WEB-SQLI", "SQL Injection", "Untrusted input alters database query structure.", "injection", DomainWebApplication, []FrameworkMapping{cweRef("CWE-89")}, []FrameworkMapping{capecRef("CAPEC-66")}, []FrameworkMapping{owaspWebRef("A03:2021"), wstgRef("WSTG-INPV-05")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity, ImpactAuthorization}, SeverityHigh, SeverityCritical, StatusDetectionSupported, "scanner_or_sast_alert", []string{"nuclei", "semgrep"}, "Use parameterized queries/prepared statements everywhere.", "Static string literal or properly parameterized query."},
		{"VULN-WEB-NOSQLI", "NoSQL Injection", "Untrusted input manipulates document or key-value query operators.", "injection", DomainWebApplication, []FrameworkMapping{cweRef("CWE-943")}, nil, []FrameworkMapping{owaspWebRef("A03:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity, ImpactAuthentication}, SeverityHigh, SeverityCritical, StatusDocumented, "sast_pattern", []string{"semgrep"}, "Validate input types strictly and avoid raw operator objects.", "Strict schema typing prevents operator injection."},
		{"VULN-WEB-CMDI", "Command Injection", "Untrusted input executes unintended operating system commands.", "injection", DomainWebApplication, []FrameworkMapping{cweRef("CWE-78")}, []FrameworkMapping{capecRef("CAPEC-88")}, []FrameworkMapping{owaspWebRef("A03:2021"), wstgRef("WSTG-INPV-12")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity, ImpactAvailability}, SeverityCritical, SeverityCritical, StatusDetectionSupported, "sast_pattern", []string{"semgrep", "nuclei"}, "Avoid shell invocation; pass argument arrays to safe APIs.", "Hardcoded constant arguments with shell disabled."},
		{"VULN-WEB-XSS", "Cross-Site Scripting (XSS)", "Untrusted input executes script in a victim browser context.", "xss", DomainWebApplication, []FrameworkMapping{cweRef("CWE-79")}, []FrameworkMapping{capecRef("CAPEC-63")}, []FrameworkMapping{owaspWebRef("A03:2021"), wstgRef("WSTG-INPV-01")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_header_or_dom_signal", []string{"zap", "nuclei", "semgrep"}, "Apply context-aware output encoding and strict CSP.", "Encoded output or non-executable Content-Type."},
		{"VULN-WEB-CSRF", "Cross-Site Request Forgery (CSRF)", "State-changing requests accepted without anti-CSRF verification.", "session", DomainWebApplication, []FrameworkMapping{cweRef("CWE-352")}, []FrameworkMapping{capecRef("CAPEC-62")}, []FrameworkMapping{owaspWebRef("A01:2021"), wstgRef("WSTG-SESS-05")}, []ImpactCategory{ImpactIntegrity, ImpactAuthorization}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_form_check", []string{"zap"}, "Enforce synchronizer CSRF tokens and SameSite cookies.", "Stateless Authorization-header-only endpoint without cookies."},
		{"VULN-WEB-SSRF", "Server-Side Request Forgery (SSRF)", "Server fetches attacker-influenced network destinations.", "ssrf", DomainWebApplication, []FrameworkMapping{cweRef("CWE-918")}, nil, []FrameworkMapping{owaspWebRef("A10:2021"), owaspAPIRef("API7:2023"), wstgRef("WSTG-INPV-19")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDetectionSupported, "sast_or_nuclei_signal", []string{"nuclei", "semgrep"}, "Allowlist schemes/hosts and block private/link-local IPs at dial time.", "URL restricted strictly to immutable static allowlist."},
		{"VULN-WEB-SSTI", "Server-Side Template Injection (SSTI)", "Untrusted input evaluated inside server template engine expressions.", "injection", DomainWebApplication, []FrameworkMapping{cweRef("CWE-1336")}, nil, []FrameworkMapping{owaspWebRef("A03:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "sast_pattern", []string{"semgrep"}, "Never concatenate untrusted input into template source.", "User data passed solely as escaped template variables."},
		{"VULN-WEB-XXE", "XML External Entity (XXE)", "XML parser resolves untrusted external entity declarations.", "xml", DomainWebApplication, []FrameworkMapping{cweRef("CWE-611")}, []FrameworkMapping{capecRef("CAPEC-201")}, []FrameworkMapping{owaspWebRef("A05:2021"), wstgRef("WSTG-INPV-07")}, []ImpactCategory{ImpactConfidentiality, ImpactAvailability}, SeverityHigh, SeverityCritical, StatusDocumented, "sast_pattern", []string{"semgrep"}, "Disable DTDs and external entity resolution in XML parsers.", "Parser explicitly configured with DTD disabled."},
		{"VULN-WEB-PATH_TRAVERSAL", "Path Traversal", "User-controlled paths escape intended storage root directory.", "filesystem", DomainWebApplication, []FrameworkMapping{cweRef("CWE-22")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityHigh, StatusDetectionSupported, "sast_or_nuclei_signal", []string{"nuclei", "semgrep"}, "Confine paths using root-handle APIs and reject '..' and symlinks.", "Filename resolved via fixed allowlist lookup."},
		{"VULN-WEB-LFI", "Local File Inclusion", "Application includes or executes unintended local filesystem files.", "filesystem", DomainWebApplication, []FrameworkMapping{cweRef("CWE-22")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "sast_pattern", []string{"semgrep"}, "Replace dynamic file includes with explicit allowlisted identifiers.", "Static include path unreachable by input."},
		{"VULN-WEB-RFI", "Remote File Inclusion", "Application includes or executes code from untrusted remote URLs.", "filesystem", DomainWebApplication, []FrameworkMapping{cweRef("CWE-98")}, nil, []FrameworkMapping{owaspWebRef("A03:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "sast_pattern", []string{"semgrep"}, "Disable remote file includes and enforce strict allowlists.", "Remote URL loading disabled in runtime configuration."},
		{"VULN-WEB-DESER", "Insecure Deserialization", "Untrusted serialized data triggers unintended object gadgets.", "deserialization", DomainWebApplication, []FrameworkMapping{cweRef("CWE-502")}, nil, []FrameworkMapping{owaspWebRef("A08:2021")}, []ImpactCategory{ImpactIntegrity, ImpactAvailability, ImpactConfidentiality}, SeverityHigh, SeverityCritical, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Avoid unsafe native deserializers; use strict JSON schemas.", "Pure data-only parser without dynamic type instantiation."},
		{"VULN-WEB-FILE_UPLOAD", "File Upload Vulnerabilities", "Insufficient upload validation permits dangerous file types or paths.", "upload", DomainWebApplication, []FrameworkMapping{cweRef("CWE-434")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactIntegrity, ImpactAvailability}, SeverityMedium, SeverityHigh, StatusDocumented, "discovery_or_sast", []string{"playwright", "semgrep"}, "Allowlist MIME/extension, verify content, store outside webroot.", "File stored as non-executable object with strict MIME controls."},
		{"VULN-WEB-OPEN_REDIRECT", "Open Redirect", "Application redirects users to unvalidated external URLs.", "redirect", DomainWebApplication, []FrameworkMapping{cweRef("CWE-601")}, nil, []FrameworkMapping{owaspWebRef("A01:2021"), wstgRef("WSTG-CLNT-04")}, []ImpactCategory{ImpactBusiness, ImpactIntegrity}, SeverityLow, SeverityMedium, StatusDetectionSupported, "passive_or_nuclei_signal", []string{"zap", "nuclei"}, "Restrict redirects to relative paths or exact allowlisted origins.", "Redirect target strictly validated against same-origin."},
		{"VULN-WEB-MISCONFIG", "Security Misconfiguration", "Insecure defaults, debug flags, or missing hardening headers.", "configuration", DomainWebApplication, []FrameworkMapping{cweRef("CWE-16")}, nil, []FrameworkMapping{owaspWebRef("A05:2021"), owaspAPIRef("API8:2023")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_http_header_check", []string{"zap", "nuclei"}, "Harden defaults, disable debug interfaces, enforce security headers.", "Non-sensitive header absent on internal non-browser endpoint."},
		{"VULN-WEB-INFO_EXPOSURE", "Sensitive Information Exposure", "Sensitive internal details or metadata disclosed in responses.", "exposure", DomainWebApplication, []FrameworkMapping{cweRef("CWE-200")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_response_inspection", []string{"zap", "nuclei"}, "Strip debug banners, stack traces, and sensitive response fields.", "Generic public metadata intended for disclosure."},

		// ── B. API Security ──
		{"VULN-API-BOLA", "Broken Object Level Authorization (BOLA / IDOR)", "Object identifier access lacks caller ownership verification.", "authorization", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-639")}, nil, []FrameworkMapping{owaspAPIRef("API1:2023"), owaspWebRef("A01:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity, ImpactAuthorization}, SeverityHigh, SeverityCritical, StatusDocumented, "authz_review", nil, "Enforce server-side ownership checks on every object lookup.", "Object intentionally public by design."},
		{"VULN-API-BFLA", "Broken Function Level Authorization (BFLA)", "Privileged API actions accessible to lower-privileged callers.", "authorization", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-862")}, nil, []FrameworkMapping{owaspAPIRef("API5:2023"), owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "authz_review", nil, "Deny by default and verify explicit role/permission per endpoint.", "Endpoint intended for all authenticated roles."},
		{"VULN-API-BOPLA", "Broken Object Property Level Authorization", "API exposes or accepts unauthorized object properties.", "authorization", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-915")}, nil, []FrameworkMapping{owaspAPIRef("API3:2023")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "schema_review", nil, "Use explicit per-endpoint input/output DTO allowlists.", "Read-only public projection fields."},
		{"VULN-API-BROKEN_AUTH", "Broken Authentication", "Weak or missing authentication controls on API endpoints.", "authentication", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-287")}, nil, []FrameworkMapping{owaspAPIRef("API2:2023"), owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication, ImpactConfidentiality}, SeverityHigh, SeverityCritical, StatusDocumented, "auth_surface_detection", []string{"playwright"}, "Apply standard token/session verification consistently.", "Explicitly public unauthenticated endpoint."},
		{"VULN-API-RESOURCE_CONSUMPTION", "Improper Resource Consumption", "Missing size, pagination, or rate limits enable exhaustion.", "availability", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-770")}, nil, []FrameworkMapping{owaspAPIRef("API4:2023")}, []ImpactCategory{ImpactAvailability, ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "policy_review", nil, "Enforce bounded body sizes, pagination caps, and rate limiting.", "Upstream gateway enforces strict quotas."},
		{"VULN-API-BUSINESS_FLOWS", "Unrestricted Access to Sensitive Business Flows", "Lack of automated-abuse controls on sensitive API flows.", "business_flow", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-840")}, nil, []FrameworkMapping{owaspAPIRef("API6:2023")}, []ImpactCategory{ImpactBusiness, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "flow_review", nil, "Apply per-account throttling and human-verification controls.", "Non-sensitive idempotent read endpoint."},
		{"VULN-API-MASS_ASSIGNMENT", "Mass Assignment", "Raw request fields bind directly to internal model attributes.", "input_binding", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-915")}, nil, []FrameworkMapping{owaspAPIRef("API3:2023")}, []ImpactCategory{ImpactIntegrity, ImpactAuthorization}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Decode JSON strictly into allowlisted request DTOs.", "Server ignores unknown fields and protected attributes."},
		{"VULN-API-EXCESSIVE_DATA", "Excessive Data Exposure", "API returns sensitive fields unused by authorized clients.", "exposure", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-200")}, nil, []FrameworkMapping{owaspAPIRef("API3:2023")}, []ImpactCategory{ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDocumented, "response_review", nil, "Filter serialized responses using explicit output DTOs.", "Public non-PII attributes."},
		{"VULN-API-INVENTORY", "Improper Inventory Management", "Shadow, legacy, or undocumented API versions remain exposed.", "governance", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-16")}, nil, []FrameworkMapping{owaspAPIRef("API9:2023")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "discovery_diff", nil, "Retire deprecated versions and reconcile OpenAPI inventory.", "Actively maintained versioned API."},
		{"VULN-API-UNSAFE_CONSUMPTION", "Unsafe API Consumption", "Application blindly trusts responses from third-party APIs.", "integration", DomainAPISecurity, []FrameworkMapping{reviewUnmapped("Requires mapping review")}, nil, []FrameworkMapping{owaspAPIRef("API10:2023")}, []ImpactCategory{ImpactIntegrity, ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDocumented, "code_review", nil, "Validate schemas, timeouts, and TLS for upstream API calls.", "Strict schema validation and egress policy enforced."},
		{"VULN-API-RATE_LIMIT_BYPASS", "Rate Limit Bypass", "Throttling bypassed via spoofed headers or alternate endpoints.", "availability", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-770")}, nil, []FrameworkMapping{owaspAPIRef("API4:2023")}, []ImpactCategory{ImpactAvailability, ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "config_review", nil, "Key rate limits on authenticated identity and trusted client IP.", "Proxy strips untrusted forwarded headers."},
		{"VULN-API-TOKEN_SESSION", "Token and Session Management Weaknesses", "Weak token lifetimes, storage, or revocation handling.", "session", DomainAPISecurity, []FrameworkMapping{cweRef("CWE-613")}, nil, []FrameworkMapping{owaspAPIRef("API2:2023")}, []ImpactCategory{ImpactAuthentication, ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDocumented, "config_review", nil, "Enforce short TTLs, server-side revocation, and secure cookies.", "Short-lived revocable tokens configured properly."},

		// ── C. Authentication & Authorization ──
		{"VULN-AUTH-BYPASS", "Authentication Bypass", "Controls intended to verify identity can be circumvented.", "authentication", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-287")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication, ImpactAuthorization, ImpactConfidentiality}, SeverityCritical, SeverityCritical, StatusDocumented, "auth_review", nil, "Enforce centralized fail-closed authentication middleware.", "Endpoint explicitly exempted as public health probe."},
		{"VULN-AUTH-WEAK_PASSWORD", "Weak Password Policy", "System permits easily guessable or short user passwords.", "credentials", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-521")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication}, SeverityLow, SeverityMedium, StatusDocumented, "policy_review", nil, "Enforce length minimums, breached-password checks, and MFA.", "Strong password policy already enforced server-side."},
		{"VULN-AUTH-CRED_STUFFING", "Credential Stuffing Exposure", "Lack of throttling or lockouts enables automated credential testing.", "credentials", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-307")}, []FrameworkMapping{capecRef("CAPEC-600")}, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication, ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "auth_policy_review", nil, "Enforce login rate limiting, monitoring, and MFA.", "Login rate limiter and lockout active."},
		{"VULN-AUTH-SESSION_FIXATION", "Session Fixation", "Session identifier is not rotated upon authentication transition.", "session", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-384")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication}, SeverityMedium, SeverityHigh, StatusDocumented, "session_review", nil, "Regenerate session tokens on login and privilege changes.", "Fresh token issued on every login event."},
		{"VULN-AUTH-SESSION_HIJACK", "Session Hijacking Indicators", "Session cookies lack HttpOnly/Secure/SameSite protections.", "session", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-614")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication, ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_cookie_flag_check", []string{"zap"}, "Set Secure, HttpOnly, and SameSite flags on session cookies.", "Local dev HTTP environment explicitly configured."},
		{"VULN-AUTH-PASSWORD_RESET", "Insecure Password Reset", "Reset tokens are predictable, reusable, or unexpiring.", "recovery", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-640")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication}, SeverityHigh, SeverityHigh, StatusDocumented, "flow_review", nil, "Use CSPRNG single-use short-TTL reset tokens bound to user.", "Cryptographic single-use token invalidates on use."},
		{"VULN-AUTH-MFA_WEAKNESS", "Multi-Factor Authentication Weaknesses", "MFA step missing, bypassable, or lacking brute-force limits.", "mfa", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-308")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication}, SeverityHigh, SeverityHigh, StatusDocumented, "barrier_detection", []string{"playwright"}, "Enforce server-side MFA completion before issuing full session.", "Step-up MFA strictly enforced server-side."},
		{"VULN-AUTH-PRIVESC", "Privilege Escalation", "Identity gains permissions beyond assigned role boundaries.", "authorization", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-269")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "authz_review", nil, "Apply least-privilege RBAC and verify privileges server-side.", "Role transition audited and strictly authorized."},
		{"VULN-AUTH-PRIVESC_HORIZ", "Horizontal Privilege Escalation", "Caller accesses resources belonging to another peer user.", "authorization", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-639")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactConfidentiality}, SeverityHigh, SeverityHigh, StatusDocumented, "tenant_review", nil, "Bind every query to authenticated caller/project scope.", "Shared team resource intentionally readable by members."},
		{"VULN-AUTH-PRIVESC_VERT", "Vertical Privilege Escalation", "Standard user invokes administrative functionality.", "authorization", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-863")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "rbac_review", nil, "Enforce server-side role checks on all admin routes.", "Endpoint requires verified admin role."},
		{"VULN-AUTH-IMPROPER_AC", "Improper Access Control", "Missing or inconsistent authorization enforcement on resources.", "authorization", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-284")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "authz_review", nil, "Centralize deny-by-default authorization middleware.", "Intentional public resource."},
		{"VULN-AUTH-JWT", "JWT Validation Weaknesses", "Unverified signatures, alg confusion, or missing exp/aud checks.", "tokens", DomainAuthAuthz, []FrameworkMapping{cweRef("CWE-347")}, nil, []FrameworkMapping{owaspAPIRef("API2:2023")}, []ImpactCategory{ImpactAuthentication, ImpactAuthorization}, SeverityHigh, SeverityCritical, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Pin allowed signing algorithm and verify sig, iss, aud, exp.", "Strict library verification with pinned algorithm."},
		{"VULN-AUTH-OAUTH_OIDC", "OAuth and OIDC Misconfiguration", "Missing state/PKCE, loose redirect URIs, or weak claim checks.", "federation", DomainAuthAuthz, []FrameworkMapping{reviewUnmapped("Requires mapping review")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactAuthentication}, SeverityHigh, SeverityHigh, StatusDocumented, "config_review", nil, "Enforce exact redirect URI allowlists, state, nonce, and PKCE.", "Exact URI matching and PKCE active."},

		// ── D. Business Logic Security ──
		{"VULN-BIZ-PAYMENT", "Payment Manipulation", "Client-modifiable totals or payment statuses alter billing.", "commerce", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-840")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactBusiness, ImpactIntegrity}, SeverityCritical, SeverityCritical, StatusDocumented, "logic_review", nil, "Compute prices and confirm payments strictly server-side.", "Signed webhook confirms final payment amount."},
		{"VULN-BIZ-PRICE", "Price Manipulation", "Negative quantities or tampered unit prices alter order value.", "commerce", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-840")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactBusiness, ImpactIntegrity}, SeverityHigh, SeverityCritical, StatusDocumented, "logic_review", nil, "Fetch authoritative catalog prices server-side; validate > 0.", "Server ignores client-sent price values."},
		{"VULN-BIZ-COUPON", "Coupon and Voucher Abuse", "Coupons stacked or reused beyond eligibility limits.", "commerce", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-840")}, nil, []FrameworkMapping{owaspAPIRef("API6:2023")}, []ImpactCategory{ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "logic_review", nil, "Enforce atomic single-use redemption constraints in DB.", "Unique redemption constraint active."},
		{"VULN-BIZ-WORKFLOW_BYPASS", "Workflow Bypass", "Multi-step state machine transitions skipped out of order.", "workflow", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-841")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactBusiness, ImpactIntegrity}, SeverityHigh, SeverityHigh, StatusDocumented, "state_machine_review", nil, "Enforce server-side state machine transitions inside transactions.", "Server rejects out-of-order state requests."},
		{"VULN-BIZ-RACE", "Race Conditions", "Concurrent requests bypass balance, quota, or uniqueness checks.", "concurrency", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-362")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactIntegrity, ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "concurrency_review", nil, "Use DB row locks (SELECT FOR UPDATE) and unique constraints.", "Atomic conditional update prevents double-spend."},
		{"VULN-BIZ-REPLAY", "Replay Attacks", "Captured valid requests reused to repeat sensitive actions.", "integrity", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-294")}, nil, []FrameworkMapping{owaspAPIRef("API6:2023")}, []ImpactCategory{ImpactIntegrity, ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "protocol_review", nil, "Enforce monotonic sequence numbers, nonces, or idempotency keys.", "Strict anti-replay nonce/sequence check active."},
		{"VULN-BIZ-TX_STATE", "Transaction State Manipulation", "Caller directly modifies immutable transaction state fields.", "workflow", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-841")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactIntegrity, ImpactBusiness}, SeverityHigh, SeverityHigh, StatusDocumented, "state_review", nil, "Derive state strictly on the server via verified transitions.", "State column excluded from client DTOs."},
		{"VULN-BIZ-DIRECT_WORKFLOW", "Insecure Direct Workflow Access", "Intermediate approval or checkout step invoked directly.", "workflow", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-841")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactBusiness}, SeverityMedium, SeverityHigh, StatusDocumented, "workflow_review", nil, "Verify prerequisite state before executing any workflow step.", "Prerequisite state checked atomically."},
		{"VULN-BIZ-QUOTA_BYPASS", "Quota and Limit Bypass", "Per-user or per-project usage quotas circumvented.", "limits", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-770")}, nil, []FrameworkMapping{owaspAPIRef("API4:2023")}, []ImpactCategory{ImpactBusiness, ImpactAvailability}, SeverityMedium, SeverityHigh, StatusDocumented, "quota_review", nil, "Reserve quota atomically before resource allocation.", "Transactional quota reservation active."},
		{"VULN-BIZ-DUPLICATE_TX", "Duplicate Transaction Processing", "Repeated submissions execute identical business transactions twice.", "concurrency", DomainBusinessLogic, []FrameworkMapping{cweRef("CWE-362")}, nil, []FrameworkMapping{owaspWebRef("A04:2021")}, []ImpactCategory{ImpactBusiness, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "idempotency_review", nil, "Require unique idempotency keys enforced by database constraint.", "Duplicate idempotency key returns original receipt."},

		// ── E. Server-Side Security ──
		{"VULN-SRV-RCE", "Remote Code Execution", "Untrusted input results in arbitrary code execution on server.", "execution", DomainServerSide, []FrameworkMapping{cweRef("CWE-94")}, nil, []FrameworkMapping{owaspWebRef("A03:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity, ImpactAvailability}, SeverityCritical, SeverityCritical, StatusDocumented, "sast_or_nuclei_signal", []string{"nuclei", "semgrep"}, "Eliminate dynamic code evaluation and isolate execution sandboxes.", "No dynamic eval/exec sink reachable by input."},
		{"VULN-SRV-SERVICE_CONFIG", "Insecure Service Configuration", "Server daemon exposes unsafe options or default settings.", "configuration", DomainServerSide, []FrameworkMapping{cweRef("CWE-16")}, nil, []FrameworkMapping{owaspWebRef("A05:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_banner_or_config", []string{"zap", "nuclei"}, "Harden runtime flags, drop privileges, disable unused modules.", "Default banner without exploitable misconfiguration."},

		// ── F. Client-Side Security ──
		{"VULN-CLI-DOM_XSS", "DOM-Based XSS", "Client JS writes untrusted data into dangerous DOM sinks.", "xss", DomainClientSide, []FrameworkMapping{cweRef("CWE-79")}, []FrameworkMapping{capecRef("CAPEC-63")}, []FrameworkMapping{owaspWebRef("A03:2021"), wstgRef("WSTG-CLNT-01")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Use safe DOM text APIs and avoid innerHTML/eval.", "Trusted static string or DOMPurify sanitization."},
		{"VULN-CLI-REFLECTED_XSS", "Reflected XSS", "Request input reflected unencoded into immediate HTML response.", "xss", DomainClientSide, []FrameworkMapping{cweRef("CWE-79")}, []FrameworkMapping{capecRef("CAPEC-63")}, []FrameworkMapping{owaspWebRef("A03:2021"), wstgRef("WSTG-INPV-01")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_or_nuclei_signal", []string{"zap", "nuclei"}, "Encode output contextually and enforce strict CSP.", "Input rendered strictly as escaped text node."},
		{"VULN-CLI-STORED_XSS", "Stored XSS", "Persisted untrusted data renders unencoded to subsequent viewers.", "xss", DomainClientSide, []FrameworkMapping{cweRef("CWE-79")}, []FrameworkMapping{capecRef("CAPEC-63")}, []FrameworkMapping{owaspWebRef("A03:2021"), wstgRef("WSTG-INPV-02")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityHigh, SeverityHigh, StatusDocumented, "stored_output_review", []string{"playwright"}, "Sanitize/encode stored data on render and deploy strict CSP.", "Framework auto-escapes persisted string fields."},
		{"VULN-CLI-CLICKJACKING", "Clickjacking", "Missing frame-ancestors/X-Frame-Options enables UI redressing.", "ui_redress", DomainClientSide, []FrameworkMapping{cweRef("CWE-1021")}, nil, []FrameworkMapping{owaspWebRef("A05:2021"), wstgRef("WSTG-CLNT-09")}, []ImpactCategory{ImpactIntegrity}, SeverityLow, SeverityMedium, StatusDetectionSupported, "passive_http_header_check", []string{"zap"}, "Set CSP frame-ancestors 'none' and X-Frame-Options: DENY.", "Intentional embeddable public widget."},
		{"VULN-CLI-BROWSER_STORAGE", "Insecure Browser Storage", "Sensitive tokens or PII stored in localStorage/sessionStorage.", "storage", DomainClientSide, []FrameworkMapping{cweRef("CWE-922")}, nil, []FrameworkMapping{owaspWebRef("A02:2021"), wstgRef("WSTG-CLNT-12")}, []ImpactCategory{ImpactConfidentiality}, SeverityLow, SeverityMedium, StatusDocumented, "client_code_review", []string{"semgrep"}, "Prefer HttpOnly Secure cookies for session credentials.", "Only non-sensitive UI preferences stored."},
		{"VULN-CLI-CORS", "CORS Misconfiguration", "Overly permissive Access-Control-Allow-Origin exposes responses.", "cors", DomainClientSide, []FrameworkMapping{cweRef("CWE-942")}, nil, []FrameworkMapping{owaspWebRef("A05:2021"), wstgRef("WSTG-CLNT-07")}, []ImpactCategory{ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "passive_http_header_check", []string{"zap", "nuclei"}, "Allowlist exact trusted origins; never reflect Origin with credentials.", "Wildcard CORS used only on public unauthenticated assets."},
		{"VULN-CLI-CSP", "Content Security Policy Weaknesses", "Missing or overly permissive CSP weakens browser defense-in-depth.", "headers", DomainClientSide, []FrameworkMapping{cweRef("CWE-693")}, nil, []FrameworkMapping{owaspWebRef("A05:2021")}, []ImpactCategory{ImpactIntegrity, ImpactConfidentiality}, SeverityLow, SeverityMedium, StatusDetectionSupported, "passive_http_header_check", []string{"zap"}, "Deploy strict nonce-based CSP without unsafe-inline/unsafe-eval.", "API-only JSON endpoint that serves no HTML."},

		// ── G. Cloud & Infrastructure Security ──
		{"VULN-CLD-PUBLIC_STORAGE", "Public Storage Exposure", "Cloud bucket or blob container permits unintended public access.", "storage", DomainCloudInfrastructure, []FrameworkMapping{cweRef("CWE-732")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactConfidentiality}, SeverityHigh, SeverityCritical, StatusUnsupported, "cspm_required", nil, "Disable public access and enforce least-privilege bucket policies.", "Bucket explicitly hosts intended public static assets."},
		{"VULN-CLD-IAM", "IAM Misconfiguration", "Overly broad cloud identity policies or trust relationships.", "iam", DomainCloudInfrastructure, []FrameworkMapping{cweRef("CWE-269")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization, ImpactConfidentiality}, SeverityHigh, SeverityCritical, StatusUnsupported, "cspm_required", nil, "Apply least-privilege IAM roles and deny wildcard permissions.", "Scoped service role required by workload."},
		{"VULN-CLD-METADATA", "Metadata Service Exposure", "Instance metadata endpoints reachable from untrusted workloads.", "metadata", DomainCloudInfrastructure, []FrameworkMapping{cweRef("CWE-918")}, nil, []FrameworkMapping{owaspWebRef("A10:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactAuthorization}, SeverityHigh, SeverityCritical, StatusDocumented, "egress_policy_check", nil, "Require IMDSv2 hop-limit=1 and block link-local egress.", "Metadata egress already blocked at proxy."},
		{"VULN-CLD-CONTAINER", "Insecure Container Configuration", "Container runs privileged, root, writable rootfs, or with broad caps.", "container", DomainCloudInfrastructure, []FrameworkMapping{cweRef("CWE-250")}, nil, []FrameworkMapping{owaspWebRef("A05:2021")}, []ImpactCategory{ImpactIntegrity, ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDocumented, "iac_review", nil, "Run non-root, read-only rootfs, cap-drop ALL, pinned digests.", "Hardened sandbox already enforced."},
		{"VULN-CLD-K8S_RBAC", "Kubernetes RBAC Misconfiguration", "Cluster roles grant excessive permissions to workloads or users.", "kubernetes", DomainCloudInfrastructure, []FrameworkMapping{cweRef("CWE-269")}, nil, []FrameworkMapping{owaspWebRef("A01:2021")}, []ImpactCategory{ImpactAuthorization}, SeverityHigh, SeverityCritical, StatusUnsupported, "k8s_audit_required", nil, "Scope RBAC to namespace least privilege; disable default automount.", "Dedicated cluster-admin break-glass account."},

		// ── H. Network Security ──
		{"VULN-NET-EXPOSED_SERVICE", "Exposed Services", "Internal services inadvertently reachable beyond intended subnet.", "exposure", DomainNetworkSecurity, []FrameworkMapping{cweRef("CWE-284")}, nil, nil, []ImpactCategory{ImpactConfidentiality, ImpactAvailability}, SeverityMedium, SeverityHigh, StatusUnsupported, "net_scan_required", nil, "Restrict ingress via network policies and firewalls.", "Public ingress intentionally exposed via TLS gateway."},
		{"VULN-NET-TLS", "TLS Misconfiguration", "Weak TLS protocols, ciphers, or unverified certificates.", "crypto", DomainNetworkSecurity, []FrameworkMapping{cweRef("CWE-327")}, nil, []FrameworkMapping{owaspWebRef("A02:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "tls_probe_required", nil, "Enforce TLS 1.2+ with modern AEAD ciphers and valid certificates.", "Isolated local lab fixture."},
		{"VULN-NET-DNS", "DNS Security Weaknesses", "Missing DNSSEC, dangling records, or unsafe resolution behavior.", "dns", DomainNetworkSecurity, []FrameworkMapping{reviewUnmapped("Requires mapping review")}, nil, nil, []ImpactCategory{ImpactIntegrity, ImpactAvailability}, SeverityLow, SeverityMedium, StatusUnsupported, "dns_audit_required", nil, "Remove dangling CNAMEs and enforce strict DNS validation.", "Static internal lab resolver."},

		// ── I. Dependency & Supply Chain Security ──
		{"VULN-SUP-VULN_DEP", "Known Vulnerable Dependencies", "Direct or transitive package carries a known security vulnerability.", "dependencies", DomainDependencySupplyChain, []FrameworkMapping{cweRef("CWE-1395")}, nil, []FrameworkMapping{owaspWebRef("A06:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity, ImpactAvailability}, SeverityMedium, SeverityCritical, StatusDocumented, "sca_required", nil, "Upgrade vulnerable dependencies to patched versions.", "Vulnerable code path unreachable in runtime build."},
		{"VULN-SUP-OUTDATED", "Outdated Components", "Unmaintained runtime or library lacks security patches.", "dependencies", DomainDependencySupplyChain, []FrameworkMapping{cweRef("CWE-1104")}, nil, []FrameworkMapping{owaspWebRef("A06:2021")}, []ImpactCategory{ImpactIntegrity, ImpactAvailability}, SeverityLow, SeverityMedium, StatusDocumented, "sca_required", nil, "Track EOL schedules and upgrade unsupported components.", "Backported vendor security patch applied."},
		{"VULN-SUP-DEP_CONFUSION", "Dependency Confusion Risk", "Private package names could resolve against public registries.", "supply_chain", DomainDependencySupplyChain, []FrameworkMapping{reviewUnmapped("Requires mapping review")}, nil, []FrameworkMapping{owaspWebRef("A08:2021")}, []ImpactCategory{ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "build_config_review", nil, "Scope internal packages and pin lockfiles with registry hashes.", "Scoped registry pinning configured."},
		{"VULN-SUP-VULN_IMAGE", "Vulnerable Container Images", "Container base or runtime image ships unpatched OS/library flaws.", "containers", DomainDependencySupplyChain, []FrameworkMapping{cweRef("CWE-1395")}, nil, []FrameworkMapping{owaspWebRef("A06:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDocumented, "image_scan_required", nil, "Rebuild on patched minimal base images pinned by @sha256 digest.", "Flaw affects unused build-only stage."},

		// ── J. Source Code & Configuration Security ──
		{"VULN-SRC-HARDCODED_SECRET", "Hardcoded Credentials", "Plaintext API keys, passwords, or private keys committed to source.", "secrets", DomainSourceCodeConfig, []FrameworkMapping{cweRef("CWE-798")}, nil, []FrameworkMapping{owaspWebRef("A07:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactAuthentication}, SeverityHigh, SeverityCritical, StatusDetectionSupported, "secret_scanner_match", []string{"gitleaks"}, "Revoke/rotate exposed secret and load via Vault/secret manager.", "Synthetic test fixture explicitly marked non-secret."},
		{"VULN-SRC-INSECURE_CRYPTO", "Insecure Cryptographic Usage", "Weak hashing, deprecated ciphers, or unsafe crypto modes.", "crypto", DomainSourceCodeConfig, []FrameworkMapping{cweRef("CWE-327")}, nil, []FrameworkMapping{owaspWebRef("A02:2021")}, []ImpactCategory{ImpactConfidentiality, ImpactIntegrity}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Use modern AEAD (AES-GCM/ChaCha20) and Argon2id/SHA-256.", "Non-security checksum identifier."},
		{"VULN-SRC-WEAK_RNG", "Weak Randomness", "Non-cryptographic PRNG used for tokens, nonces, or secrets.", "crypto", DomainSourceCodeConfig, []FrameworkMapping{cweRef("CWE-330")}, nil, []FrameworkMapping{owaspWebRef("A02:2021")}, []ImpactCategory{ImpactAuthentication, ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Use OS CSPRNG (crypto/rand or node:crypto.randomBytes).", "Non-security jitter/UI animation seed."},
		{"VULN-SRC-INSECURE_ERROR", "Insecure Error Handling", "Detailed internal stack traces or errors leaked to external callers.", "errors", DomainSourceCodeConfig, []FrameworkMapping{cweRef("CWE-209")}, nil, []FrameworkMapping{owaspWebRef("A05:2021")}, []ImpactCategory{ImpactConfidentiality}, SeverityLow, SeverityMedium, StatusDetectionSupported, "sast_or_passive_response", []string{"semgrep", "zap"}, "Return sanitized error codes externally; log details server-side.", "Internal-only debug test harness."},
		{"VULN-SRC-SENSITIVE_LOG", "Sensitive Data Logging", "Credentials, tokens, or PII written to logs or telemetry.", "logging", DomainSourceCodeConfig, []FrameworkMapping{cweRef("CWE-532")}, nil, []FrameworkMapping{owaspWebRef("A09:2021")}, []ImpactCategory{ImpactConfidentiality}, SeverityMedium, SeverityHigh, StatusDetectionSupported, "sast_pattern", []string{"semgrep"}, "Scrub secrets and PII through centralized redactors prior to logging.", "Field explicitly masked with [REDACTED]."},
	}

	out := make([]VulnerabilityEntry, 0, len(specs))
	for _, s := range specs {
		out = append(out, makeEntry(s))
	}
	return out
}
