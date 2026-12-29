// Package vulnintel provides SENTRIQ's normalized, extensible Vulnerability Intelligence
// and Attack Taxonomy foundation (E7-T04-1). It contains structured security knowledge,
// framework mapping provenance, 3-stage detection/validation/impact models, and deterministic
// classification guards — zero exploit execution or destructive payloads.
package vulnintel

import "errors"

// TaxonomyVersion identifies the active schema & catalog baseline version.
const TaxonomyVersion = "1.0.0"

// DomainID enumerates the 10 core security domains (A–J).
type DomainID string

const (
	DomainWebApplication        DomainID = "web_application"
	DomainAPISecurity           DomainID = "api_security"
	DomainAuthAuthz             DomainID = "auth_authz"
	DomainBusinessLogic         DomainID = "business_logic"
	DomainServerSide            DomainID = "server_side"
	DomainClientSide            DomainID = "client_side"
	DomainCloudInfrastructure   DomainID = "cloud_infrastructure"
	DomainNetworkSecurity       DomainID = "network_security"
	DomainDependencySupplyChain DomainID = "dependency_supply_chain"
	DomainSourceCodeConfig      DomainID = "source_code_config"
)

// ImplementationStatus honestly separates documented knowledge from real implemented capability.
type ImplementationStatus string

const (
	StatusDocumented            ImplementationStatus = "DOCUMENTED"
	StatusDetectionSupported    ImplementationStatus = "DETECTION_SUPPORTED"
	StatusValidationDesigned    ImplementationStatus = "VALIDATION_DESIGNED"
	StatusValidationImplemented ImplementationStatus = "VALIDATION_IMPLEMENTED"
	StatusValidationVerified    ImplementationStatus = "VALIDATION_VERIFIED"
	StatusUnsupported           ImplementationStatus = "UNSUPPORTED"
)

// FrameworkType identifies authoritative external security frameworks (never interchangeable).
type FrameworkType string

const (
	FrameworkOWASPTop10      FrameworkType = "OWASP_TOP10"
	FrameworkOWASPAPITop10   FrameworkType = "OWASP_API_TOP10"
	FrameworkOWASPWSTG       FrameworkType = "OWASP_WSTG"
	FrameworkOWASPASVS       FrameworkType = "OWASP_ASVS"
	FrameworkCWE             FrameworkType = "CWE"
	FrameworkCVE             FrameworkType = "CVE"
	FrameworkCAPEC           FrameworkType = "CAPEC"
	FrameworkMITREATTACK     FrameworkType = "MITRE_ATTACK"
	FrameworkCloudSecurity   FrameworkType = "CLOUD_SECURITY"
	FrameworkNetworkSecurity FrameworkType = "NETWORK_SECURITY"
)

// MappingRelation enforces explicit semantics for every framework link.
type MappingRelation string

const (
	RelationWeaknessClass      MappingRelation = "WEAKNESS_CLASS"
	RelationInstanceCVE        MappingRelation = "INSTANCE_CVE"
	RelationAttackPattern      MappingRelation = "ATTACK_PATTERN"
	RelationAdversaryTechnique MappingRelation = "ADVERSARY_TECHNIQUE"
	RelationRiskCategory       MappingRelation = "RISK_CATEGORY"
	RelationTestingGuide       MappingRelation = "TESTING_GUIDE"
	RelationVerificationReq    MappingRelation = "VERIFICATION_REQ"
	RelationCloudControl       MappingRelation = "CLOUD_CONTROL"
	RelationNetworkControl     MappingRelation = "NETWORK_CONTROL"
	RelationUnmapped           MappingRelation = "UNMAPPED"
)

// ReviewStatus tracks whether a mapping identifier has been explicitly verified.
type ReviewStatus string

const (
	ReviewVerified       ReviewStatus = "VERIFIED"
	ReviewRequired       ReviewStatus = "REVIEW_REQUIRED"
	ReviewStatusUnmapped ReviewStatus = "UNMAPPED"
)

// ImpactCategory enumerates supported security & business impact dimensions.
type ImpactCategory string

const (
	ImpactConfidentiality ImpactCategory = "confidentiality"
	ImpactIntegrity       ImpactCategory = "integrity"
	ImpactAvailability    ImpactCategory = "availability"
	ImpactAuthentication  ImpactCategory = "authentication"
	ImpactAuthorization   ImpactCategory = "authorization"
	ImpactBusiness        ImpactCategory = "business"
)

// SeverityLevel aligns with apps/api/internal/securityfinding severity constants.
type SeverityLevel string

const (
	SeverityCritical      SeverityLevel = "Critical"
	SeverityHigh          SeverityLevel = "High"
	SeverityMedium        SeverityLevel = "Medium"
	SeverityLow           SeverityLevel = "Low"
	SeverityInformational SeverityLevel = "Informational"
)

// OrchestratorEvaluationState distinguishes detection alerts from confirmed vulnerabilities.
type OrchestratorEvaluationState string

const (
	EvalKnownClass            OrchestratorEvaluationState = "KNOWN_CLASS"
	EvalSuspected             OrchestratorEvaluationState = "SUSPECTED"
	EvalConfirmed             OrchestratorEvaluationState = "CONFIRMED"
	EvalInconclusive          OrchestratorEvaluationState = "INCONCLUSIVE"
	EvalFalsePositive         OrchestratorEvaluationState = "FALSE_POSITIVE"
	EvalUnsupportedValidation OrchestratorEvaluationState = "UNSUPPORTED_VALIDATION"
)

// Sentinel errors returned deterministically by validation and lookup helpers.
var (
	ErrInvalidEntry          = errors.New("vulnintel: invalid vulnerability intelligence record")
	ErrDuplicateEntry        = errors.New("vulnintel: duplicate vulnerability identifier or canonical name")
	ErrInvalidFrameworkID    = errors.New("vulnintel: invalid or unrecognized framework identifier")
	ErrInvalidRelation       = errors.New("vulnintel: framework identifier does not match relation type")
	ErrInvalidStatus         = errors.New("vulnintel: invalid implementation status or missing prerequisites")
	ErrInvalidSeverity       = errors.New("vulnintel: invalid severity level or max < default")
	ErrMissingEvidence       = errors.New("vulnintel: missing required evidence definitions")
	ErrIncompatibleVersion   = errors.New("vulnintel: incompatible taxonomy major version")
	ErrFabricatedIdentifier  = errors.New("vulnintel: LLM-claimed identifier not present in verified registry")
	ErrUnsupportedValidation = errors.New("vulnintel: validation is unsupported for this vulnerability class")
)

// FrameworkMapping links one vulnerability class to one authoritative framework reference
// with explicit relationship semantics and provenance.
type FrameworkMapping struct {
	Framework    FrameworkType   `json:"framework"`
	Identifier   string          `json:"identifier"`
	Relation     MappingRelation `json:"relation"`
	Provenance   string          `json:"provenance"`
	ReviewStatus ReviewStatus    `json:"review_status"`
	Notes        string          `json:"notes,omitempty"`
}

// DetectionMethod describes Stage 1 detection signals (never treated as confirmation).
type DetectionMethod struct {
	MethodID       string   `json:"method_id"`
	SignalType     string   `json:"signal_type"`
	Summary        string   `json:"summary"`
	ScannerSources []string `json:"scanner_sources,omitempty"`
}

// ValidationMethod describes Stage 2 safe, authorized validation criteria (no destructive payloads).
type ValidationMethod struct {
	MethodID               string   `json:"method_id"`
	StrategySummary        string   `json:"strategy_summary"`
	AuthorizedConditions   []string `json:"authorized_conditions"`
	ExpectedObservations   []string `json:"expected_observations"`
	PositiveCriteria       []string `json:"positive_criteria"`
	NegativeCriteria       []string `json:"negative_criteria"`
	InconclusiveConditions []string `json:"inconclusive_conditions"`
	RequiredEvidence       []string `json:"required_evidence"`
	Supported              bool     `json:"supported"`
}

// SeverityGuidance defines bounded default and maximum severities for a class.
type SeverityGuidance struct {
	DefaultSeverity SeverityLevel `json:"default_severity"`
	MaxSeverity     SeverityLevel `json:"max_severity"`
	Rationale       string        `json:"rationale"`
}

// ConfidenceRequirements separates detection alerts from confirmed status.
type ConfidenceRequirements struct {
	MinimumForDetection string `json:"minimum_for_detection"`
	MinimumForConfirmed string `json:"minimum_for_confirmed"`
	Notes               string `json:"notes"`
}

// VulnerabilityEntry represents one normalized, extensible record in SENTRIQ's taxonomy.
type VulnerabilityEntry struct {
	VulnerabilityID         string                 `json:"vulnerability_id"`
	Name                    string                 `json:"name"`
	Description             string                 `json:"description"`
	Domain                  DomainID               `json:"domain"`
	Subcategory             string                 `json:"subcategory"`
	WeaknessIdentifiers     []FrameworkMapping     `json:"weakness_identifiers"`
	CVEIdentifiers          []FrameworkMapping     `json:"cve_identifiers"`
	CAPECIdentifiers        []FrameworkMapping     `json:"capec_identifiers"`
	OWASPMappings           []FrameworkMapping     `json:"owasp_mappings"`
	AttackTechniqueMappings []FrameworkMapping     `json:"attack_technique_mappings"`
	AffectedComponents      []string               `json:"affected_components"`
	Prerequisites           []string               `json:"prerequisites"`
	DetectionMethods        []DetectionMethod      `json:"detection_methods"`
	ValidationMethods       []ValidationMethod     `json:"validation_methods"`
	RequiredTools           []string               `json:"required_tools"`
	RequiredPermissions     []string               `json:"required_permissions"`
	RequiredTestData        []string               `json:"required_test_data"`
	ExpectedEvidence        []string               `json:"expected_evidence"`
	ImpactCategories        []ImpactCategory       `json:"impact_categories"`
	SeverityGuidance        SeverityGuidance       `json:"severity_guidance"`
	ConfidenceRequirements  ConfidenceRequirements `json:"confidence_requirements"`
	FalsePositiveIndicators []string               `json:"false_positive_indicators"`
	RemediationGuidance     []string               `json:"remediation_guidance"`
	References              []string               `json:"references"`
	TaxonomyVersion         string                 `json:"taxonomy_version"`
	LastReviewedAt          string                 `json:"last_reviewed_at"`
	ImplementationStatus    ImplementationStatus   `json:"implementation_status"`
}

// NormalizedFindingInput represents a scanner/source finding passed into deterministic classification.
type NormalizedFindingInput struct {
	ToolSource       string
	RuleOrTemplateID string
	Title            string
	CWEIDs           []string
	OWASPIDs         []string
	CVEIDs           []string
	Severity         SeverityLevel
	HasEvidence      bool
	FalsePositiveTag bool
}

// ClassificationResult is the deterministic output consumed by the AI Orchestrator.
// A scanner alert NEVER auto-promotes to EvalConfirmed without validated confirmation evidence.
type ClassificationResult struct {
	Matched             bool                        `json:"matched"`
	VulnerabilityID     string                      `json:"vulnerability_id,omitempty"`
	Domain              DomainID                    `json:"domain,omitempty"`
	Implementation      ImplementationStatus        `json:"implementation_status,omitempty"`
	State               OrchestratorEvaluationState `json:"state"`
	ValidationSupported bool                        `json:"validation_supported"`
	SuggestedSeverity   SeverityLevel               `json:"suggested_severity,omitempty"`
	RequiredEvidence    []string                    `json:"required_evidence,omitempty"`
	Reason              string                      `json:"reason"`
}
