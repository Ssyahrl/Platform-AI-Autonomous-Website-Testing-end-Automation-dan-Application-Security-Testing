package secassessment

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// CoverageStatus explicitly declares actual platform capability for a taxonomy category.
// Importing a framework name never upgrades a category to SUPPORTED.
type CoverageStatus string

const (
	CoverageSupported    CoverageStatus = "SUPPORTED"
	CoveragePartial      CoverageStatus = "PARTIAL"
	CoveragePlanned      CoverageStatus = "PLANNED"
	CoverageNotSupported CoverageStatus = "NOT_SUPPORTED"
)

// FrameworkID identifies authoritative cybersecurity taxonomies and knowledge bases.
type FrameworkID string

const (
	FrameworkMITREATTACK   FrameworkID = "MITRE_ATTACK"
	FrameworkMITRECWE      FrameworkID = "MITRE_CWE"
	FrameworkMITRECAPEC    FrameworkID = "MITRE_CAPEC"
	FrameworkCVE           FrameworkID = "CVE"
	FrameworkOWASPTop10    FrameworkID = "OWASP_TOP10"
	FrameworkOWASPAPITop10 FrameworkID = "OWASP_API_TOP10"
	FrameworkOWASPASVS     FrameworkID = "OWASP_ASVS"
	FrameworkNISTCSF       FrameworkID = "NIST_CSF"
	FrameworkCISBenchmarks FrameworkID = "CIS_BENCHMARKS"
)

// FrameworkReference maps a taxonomy category or finding to an authoritative external identifier.
type FrameworkReference struct {
	Framework FrameworkID `json:"framework"`
	Code      string      `json:"code"`
	Title     string      `json:"title,omitempty"`
}

// TaxonomyCategory defines one extensible domain inside SENTRIQ's global cybersecurity taxonomy.
type TaxonomyCategory struct {
	ID             string               `json:"id"`
	Name           string               `json:"name"`
	Description    string               `json:"description"`
	CoverageStatus CoverageStatus       `json:"coverage_status"`
	CoverageNotes  string               `json:"coverage_notes"`
	Frameworks     []FrameworkReference `json:"frameworks"`
	TargetTypes    []string             `json:"target_types"`
}

// TaxonomyRegistry is a concurrency-safe, extensible catalog of security assessment categories.
// Future domains and authoritative mappings can be registered without modifying core policy code.
type TaxonomyRegistry struct {
	mu      sync.RWMutex
	entries map[string]TaxonomyCategory
}

// IsValidCoverageStatus reports whether s is a valid explicit coverage status.
func IsValidCoverageStatus(s CoverageStatus) bool {
	switch s {
	case CoverageSupported, CoveragePartial, CoveragePlanned, CoverageNotSupported:
		return true
	default:
		return false
	}
}

// NewTaxonomyRegistry constructs a registry seeded with the 23 baseline global domains.
// All statuses honestly reflect actual E7-T01 repository capabilities (no false SUPPORTED claims).
func NewTaxonomyRegistry() *TaxonomyRegistry {
	reg := &TaxonomyRegistry{entries: make(map[string]TaxonomyCategory, 24)}
	for _, cat := range defaultTaxonomyCategories() {
		reg.entries[cat.ID] = cloneCategory(cat)
	}
	return reg
}

// Register adds a new taxonomy category dynamically (rejects duplicates and invalid statuses).
func (r *TaxonomyRegistry) Register(cat TaxonomyCategory) error {
	id := strings.ToLower(strings.TrimSpace(cat.ID))
	if id == "" {
		return fmt.Errorf("%w: taxonomy category id is required", ErrInvalidAssessmentOp)
	}
	if strings.TrimSpace(cat.Name) == "" {
		return fmt.Errorf("%w: taxonomy category name is required", ErrInvalidAssessmentOp)
	}
	if !IsValidCoverageStatus(cat.CoverageStatus) {
		return fmt.Errorf("%w: invalid coverage status %q", ErrInvalidAssessmentOp, cat.CoverageStatus)
	}
	if len(cat.Frameworks) == 0 {
		return fmt.Errorf("%w: taxonomy category %q must reference at least one framework", ErrInvalidAssessmentOp, id)
	}
	cat.ID = id
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[id]; exists {
		return fmt.Errorf("%w: taxonomy category %q already registered", ErrInvalidAssessmentOp, id)
	}
	r.entries[id] = cloneCategory(cat)
	return nil
}

// Get returns a copy of the named category if registered.
func (r *TaxonomyRegistry) Get(id string) (TaxonomyCategory, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cat, ok := r.entries[strings.ToLower(strings.TrimSpace(id))]
	if !ok {
		return TaxonomyCategory{}, false
	}
	return cloneCategory(cat), true
}

// List returns all registered categories sorted deterministically by ID.
func (r *TaxonomyRegistry) List() []TaxonomyCategory {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TaxonomyCategory, 0, len(r.entries))
	for _, cat := range r.entries {
		out = append(out, cloneCategory(cat))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CoverageSummary returns counts per explicit CoverageStatus.
func (r *TaxonomyRegistry) CoverageSummary() map[CoverageStatus]int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	counts := map[CoverageStatus]int{
		CoverageSupported:    0,
		CoveragePartial:      0,
		CoveragePlanned:      0,
		CoverageNotSupported: 0,
	}
	for _, cat := range r.entries {
		counts[cat.CoverageStatus]++
	}
	return counts
}

func cloneCategory(c TaxonomyCategory) TaxonomyCategory {
	out := c
	out.Frameworks = append([]FrameworkReference(nil), c.Frameworks...)
	out.TargetTypes = append([]string(nil), c.TargetTypes...)
	return out
}

func defaultTaxonomyCategories() []TaxonomyCategory {
	return []TaxonomyCategory{
		{
			ID:             "web_app",
			Name:           "Web Application Security",
			Description:    "Server-side and client-side web application attack surface, injection, XSS, CSRF, and session flaws.",
			CoverageStatus: CoveragePartial,
			CoverageNotes:  "E6-T02b/c DOM+AX discovery and securityfinding schema exist; ZAP/Nuclei workers pending E8.",
			TargetTypes:    []string{"web", "website"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A01-A10:2021"},
				{Framework: FrameworkOWASPASVS, Code: "ASVS-4.0"},
				{Framework: FrameworkMITRECWE, Code: "CWE-79,CWE-89,CWE-352"},
				{Framework: FrameworkMITRECAPEC, Code: "CAPEC-66,CAPEC-86"},
			},
		},
		{
			ID:             "api",
			Name:           "API Security",
			Description:    "REST/GraphQL/gRPC API authorization, rate limits, schema validation, and excessive data exposure.",
			CoverageStatus: CoveragePartial,
			CoverageNotes:  "API finding model and endpoint mapping available; automated API fuzzer/scanner workers planned.",
			TargetTypes:    []string{"api", "web", "website"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPAPITop10, Code: "API1-API10:2023"},
				{Framework: FrameworkMITRECWE, Code: "CWE-284,CWE-639,CWE-915"},
			},
		},
		{
			ID:             "network",
			Name:           "Network Security",
			Description:    "Exposed services, ingress/egress filtering, TLS hygiene, and lateral movement paths.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Egress SSRF policy is implemented; authorized target network scanning worker is planned.",
			TargetTypes:    []string{"network", "web", "website"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITREATTACK, Code: "TA0007,TA0008"},
				{Framework: FrameworkNISTCSF, Code: "PR.PT-4,DE.CM-1"},
			},
		},
		{
			ID:             "cloud",
			Name:           "Cloud Security",
			Description:    "IAM policies, storage buckets, metadata exposure, serverless permissions, and cloud posture.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Cloud metadata SSRF blocking exists in egress policy; CSPM assessment adapter planned.",
			TargetTypes:    []string{"cloud", "container"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkCISBenchmarks, Code: "CIS-Cloud"},
				{Framework: FrameworkMITREATTACK, Code: "TA0001-Cloud"},
			},
		},
		{
			ID:             "container_infra",
			Name:           "Infrastructure and Container Security",
			Description:    "Container hardening, image vulnerabilities, Kubernetes RBAC, and host isolation.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Immutable digest locking exists in deploy/images.lock; container vulnerability scanner worker planned.",
			TargetTypes:    []string{"container", "infrastructure"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkCISBenchmarks, Code: "CIS-Docker,CIS-Kubernetes"},
				{Framework: FrameworkCVE, Code: "NVD-Container-Feeds"},
			},
		},
		{
			ID:             "os",
			Name:           "Operating System Security",
			Description:    "Kernel hardening, local privilege escalation checks, patch levels, and system permissions.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "No OS-level agent or host audit worker implemented in E7-T01.",
			TargetTypes:    []string{"host", "os"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkCISBenchmarks, Code: "CIS-OS"},
				{Framework: FrameworkMITREATTACK, Code: "TA0004"},
			},
		},
		{
			ID:             "iam",
			Name:           "Identity and Access Management",
			Description:    "Identity lifecycle, federation, SSO/OIDC flows, role boundaries, and least-privilege controls.",
			CoverageStatus: CoveragePartial,
			CoverageNotes:  "E6-T02c detects login/registration/logout/MFA/SSO surfaces without bypassing controls.",
			TargetTypes:    []string{"web", "website", "api", "cloud"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPASVS, Code: "V2,V3,V4"},
				{Framework: FrameworkNISTCSF, Code: "PR.AC-1,PR.AC-4"},
			},
		},
		{
			ID:             "authz",
			Name:           "Authentication and Authorization",
			Description:    "Broken authentication, session management, IDOR/BOLA, privilege escalation, and access barriers.",
			CoverageStatus: CoveragePartial,
			CoverageNotes:  "E6-T02c covers authenticated exploration, session expiry/cleanup, and CAPTCHA/MFA/OTP barrier detection.",
			TargetTypes:    []string{"web", "website", "api"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A01:2021,A07:2021"},
				{Framework: FrameworkOWASPAPITop10, Code: "API1:2023,API2:2023,API5:2023"},
				{Framework: FrameworkMITRECWE, Code: "CWE-287,CWE-306,CWE-639,CWE-862"},
			},
		},
		{
			ID:             "database",
			Name:           "Database Security",
			Description:    "Database exposure, access control, encryption at rest, parameterization, and backup security.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "No dedicated database assessment worker implemented yet.",
			TargetTypes:    []string{"database", "api"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITRECWE, Code: "CWE-89,CWE-311"},
				{Framework: FrameworkCISBenchmarks, Code: "CIS-PostgreSQL"},
			},
		},
		{
			ID:             "mobile",
			Name:           "Mobile Application Security",
			Description:    "Android/iOS static binary review, local storage, deep links, and transport security.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "Out of scope for current web/API/repo platform workers.",
			TargetTypes:    []string{"mobile"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPASVS, Code: "OWASP-MASVS"},
				{Framework: FrameworkMITREATTACK, Code: "ATT&CK-Mobile"},
			},
		},
		{
			ID:             "source_code",
			Name:           "Source-Code Security",
			Description:    "Static analysis (SAST), unsafe sinks, logic flaws, and hardcoded secrets in repositories.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Semgrep and Gitleaks image digests pinned in deploy/images.lock; workers/source-audit pending E9.",
			TargetTypes:    []string{"github_repo"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITRECWE, Code: "CWE-Top-25"},
				{Framework: FrameworkOWASPASVS, Code: "V5,V14"},
			},
		},
		{
			ID:             "supply_chain",
			Name:           "Software Supply-Chain Security",
			Description:    "Third-party dependencies, SBOM integrity, known CVEs, and leaked package credentials.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Dependency/SCA scanner worker planned alongside source-audit milestone.",
			TargetTypes:    []string{"github_repo", "container"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A06:2021,A08:2021"},
				{Framework: FrameworkCVE, Code: "OSV,NVD"},
			},
		},
		{
			ID:             "cicd",
			Name:           "CI/CD Security",
			Description:    "Pipeline permissions, secret exposure, untrusted build triggers, and artifact signing.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Planned extension under repository and supply-chain assessment.",
			TargetTypes:    []string{"github_repo"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A08:2021"},
				{Framework: FrameworkMITREATTACK, Code: "T1195"},
			},
		},
		{
			ID:             "crypto",
			Name:           "Cryptographic Weaknesses",
			Description:    "Weak algorithms, broken TLS configuration, key management, and insufficient randomness.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "TLS verification enforced in egress policy; dedicated TLS/crypto analyzer planned.",
			TargetTypes:    []string{"web", "website", "api", "github_repo"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A02:2021"},
				{Framework: FrameworkMITRECWE, Code: "CWE-327,CWE-328,CWE-330"},
			},
		},
		{
			ID:             "wireless",
			Name:           "Wireless Security",
			Description:    "Wi-Fi/BLE protocol and access-point configuration weaknesses.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "Requires physical RF interfaces; outside cloud/web platform scope.",
			TargetTypes:    []string{"wireless"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkNISTCSF, Code: "PR.AC-5"},
			},
		},
		{
			ID:             "dns_email",
			Name:           "DNS and Email Security",
			Description:    "SPF, DKIM, DMARC, DNSSEC, dangling records, and subdomain takeover risks.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "No active DNS/email posture worker implemented yet.",
			TargetTypes:    []string{"domain", "network"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITREATTACK, Code: "T1584.001,T1566"},
				{Framework: FrameworkNISTCSF, Code: "PR.DS-2"},
			},
		},
		{
			ID:             "iot_embedded",
			Name:           "IoT and Embedded Systems",
			Description:    "Firmware analysis, hardware debug interfaces, and embedded protocol security.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "No firmware or embedded target worker implemented.",
			TargetTypes:    []string{"iot"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITREATTACK, Code: "ATT&CK-ICS"},
			},
		},
		{
			ID:             "active_directory",
			Name:           "Active Directory and Enterprise Environments",
			Description:    "Kerberos/LDAP misconfigurations, delegation paths, GPO abuse, and domain trust risks.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "No enterprise AD assessment module implemented.",
			TargetTypes:    []string{"enterprise_ad"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITREATTACK, Code: "T1558,T1068,T1484"},
			},
		},
		{
			ID:             "malware_ransomware",
			Name:           "Malware and Ransomware Indicators",
			Description:    "Detection of malicious artifacts, persistence indicators, and ransomware readiness gaps.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "No malware sandbox or EDR telemetry connector implemented.",
			TargetTypes:    []string{"host", "endpoint"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITREATTACK, Code: "TA0040"},
				{Framework: FrameworkNISTCSF, Code: "DE.CM-4"},
			},
		},
		{
			ID:             "phishing_social",
			Name:           "Phishing and Social-Engineering Indicators",
			Description:    "Impersonation risks, MFA-fatigue exposure, and user-facing trust indicator gaps.",
			CoverageStatus: CoverageNotSupported,
			CoverageNotes:  "No social-engineering simulation module implemented (and no external phishing sends allowed).",
			TargetTypes:    []string{"domain", "email"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkMITREATTACK, Code: "T1566"},
				{Framework: FrameworkMITRECAPEC, Code: "CAPEC-98"},
			},
		},
		{
			ID:             "misconfiguration",
			Name:           "Misconfiguration and Exposure",
			Description:    "Security headers, CORS, debug endpoints, default credentials, and directory listings.",
			CoverageStatus: CoveragePartial,
			CoverageNotes:  "E6 discovery surfaces exposed pages/endpoints; automated passive misconfig checks pending E8.",
			TargetTypes:    []string{"web", "website", "api", "container", "cloud"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A05:2021"},
				{Framework: FrameworkOWASPAPITop10, Code: "API8:2023"},
				{Framework: FrameworkMITRECWE, Code: "CWE-16,CWE-200"},
			},
		},
		{
			ID:             "logging_monitoring",
			Name:           "Logging, Monitoring, and Detection Weaknesses",
			Description:    "Audit completeness, tamper resistance, alerting gaps, and secret leakage in logs.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "SENTRIQ enforces internal hash-chain auditlog and evidence scrubbing; target-side audit review planned.",
			TargetTypes:    []string{"web", "website", "api", "github_repo"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkOWASPTop10, Code: "A09:2021"},
				{Framework: FrameworkNISTCSF, Code: "DE.AE-3,DE.CM-3"},
			},
		},
		{
			ID:             "emerging_threats",
			Name:           "Emerging Vulnerabilities and Attack Techniques",
			Description:    "Zero-day/N-day CVE advisories, template-driven checks, and newly published ATT&CK techniques.",
			CoverageStatus: CoveragePlanned,
			CoverageNotes:  "Nuclei digest pinned in deploy/images.lock; threat-feed ingestion pipeline planned.",
			TargetTypes:    []string{"web", "website", "api", "container", "github_repo"},
			Frameworks: []FrameworkReference{
				{Framework: FrameworkCVE, Code: "CVE-Feed"},
				{Framework: FrameworkMITREATTACK, Code: "Enterprise-Latest"},
				{Framework: FrameworkMITRECAPEC, Code: "CAPEC-Latest"},
			},
		},
	}
}
