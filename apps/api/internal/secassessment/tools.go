package secassessment

import (
	"fmt"
	"sort"
	"strings"
)

// ToolAvailability reflects honest runtime readiness inside the repository.
type ToolAvailability string

const (
	// ToolImagePinnedWorkerPending means the immutable container image digest is pinned in
	// deploy/images.lock, while the hardened worker wrapper is scheduled for E8/E9.
	ToolImagePinnedWorkerPending ToolAvailability = "IMAGE_PINNED_WORKER_PENDING"
	// ToolPlanned means the integration is architected but not yet pinned/wired.
	ToolPlanned ToolAvailability = "PLANNED"
	// ToolNotInstalled means the tool is unavailable in the local runtime.
	ToolNotInstalled ToolAvailability = "NOT_INSTALLED"
)

// ToolDescriptor describes a vetted security assessment tool and its strict execution constraints.
type ToolDescriptor struct {
	ID              string           `json:"id"`
	DisplayName     string           `json:"display_name"`
	CategoryIDs     []string         `json:"category_ids"`
	TargetTypes     []string         `json:"target_types"`
	SafeModes       []AssessmentMode `json:"safe_modes"`
	RequiresActive  bool             `json:"requires_active_scan"`
	PinnedImageRef  string           `json:"pinned_image_ref,omitempty"`
	Availability    ToolAvailability `json:"availability"`
	UsesEgressProxy bool             `json:"uses_egress_proxy"`
	Description     string           `json:"description"`
}

// ToolSelectionRequest specifies target context and policy bounds for deterministic tool selection.
type ToolSelectionRequest struct {
	TargetType       string
	Policy           PolicyDecision
	RequestedToolIDs []string
	CategoryIDs      []string
}

// ToolSelectionResult reports both selected tools and explicitly rejected tools with reasons.
type ToolSelectionResult struct {
	Selected []ToolDescriptor `json:"selected"`
	Rejected []ToolRejection  `json:"rejected"`
}

// ToolRejection explains why a candidate tool was excluded by policy or compatibility checks.
type ToolRejection struct {
	ToolID string `json:"tool_id"`
	Reason string `json:"reason"`
}

// ToolCatalog holds the curated allowlist of security assessment tools (no arbitrary commands).
type ToolCatalog struct {
	tools map[string]ToolDescriptor
}

// NewDefaultToolCatalog returns SENTRIQ's vetted tool catalog aligned with deploy/images.lock.
func NewDefaultToolCatalog() *ToolCatalog {
	items := []ToolDescriptor{
		{
			ID:              "zap",
			DisplayName:     "OWASP ZAP",
			CategoryIDs:     []string{"web_app", "api", "misconfiguration", "authz"},
			TargetTypes:     []string{"web", "website", "api"},
			SafeModes:       []AssessmentMode{ModeSafeValidation, ModeDeepExploitation},
			RequiresActive:  false,
			PinnedImageRef:  "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c",
			Availability:    ToolImagePinnedWorkerPending,
			UsesEgressProxy: true,
			Description:     "Passive spider/baseline checks in SAFE_VALIDATION; controlled active checks only in DEEP_EXPLOITATION lab mode.",
		},
		{
			ID:              "nuclei",
			DisplayName:     "ProjectDiscovery Nuclei",
			CategoryIDs:     []string{"web_app", "api", "misconfiguration", "emerging_threats"},
			TargetTypes:     []string{"web", "website", "api"},
			SafeModes:       []AssessmentMode{ModeSafeValidation, ModeDeepExploitation},
			RequiresActive:  true,
			PinnedImageRef:  "docker.io/projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb",
			Availability:    ToolImagePinnedWorkerPending,
			UsesEgressProxy: true,
			Description:     "Curated template-driven exposure and CVE verification gated by allow_active_scan and egress proxy.",
		},
		{
			ID:              "semgrep",
			DisplayName:     "Semgrep SAST",
			CategoryIDs:     []string{"source_code", "crypto", "authz"},
			TargetTypes:     []string{"github_repo"},
			SafeModes:       []AssessmentMode{ModeSafeValidation, ModeDeepExploitation},
			RequiresActive:  false,
			PinnedImageRef:  "docker.io/semgrep/semgrep:1.188.0@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8",
			Availability:    ToolImagePinnedWorkerPending,
			UsesEgressProxy: false,
			Description:     "Offline static source-code analysis inside read-only repository workspace.",
		},
		{
			ID:              "gitleaks",
			DisplayName:     "Gitleaks Secret Scanner",
			CategoryIDs:     []string{"source_code", "supply_chain", "logging_monitoring"},
			TargetTypes:     []string{"github_repo"},
			SafeModes:       []AssessmentMode{ModeSafeValidation, ModeDeepExploitation},
			RequiresActive:  false,
			PinnedImageRef:  "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
			Availability:    ToolImagePinnedWorkerPending,
			UsesEgressProxy: false,
			Description:     "Offline secret exposure detection with strict output redaction.",
		},
		{
			ID:              "dependency_scanner",
			DisplayName:     "Dependency Vulnerability Scanner (SCA)",
			CategoryIDs:     []string{"supply_chain", "emerging_threats"},
			TargetTypes:     []string{"github_repo", "container"},
			SafeModes:       []AssessmentMode{ModeSafeValidation, ModeDeepExploitation},
			RequiresActive:  false,
			Availability:    ToolPlanned,
			UsesEgressProxy: false,
			Description:     "Planned manifest/SBOM dependency vulnerability analysis (e.g., OSV/Trivy).",
		},
		{
			ID:              "container_scanner",
			DisplayName:     "Container & Infrastructure Scanner",
			CategoryIDs:     []string{"container_infra", "cloud", "misconfiguration"},
			TargetTypes:     []string{"container", "infrastructure"},
			SafeModes:       []AssessmentMode{ModeSafeValidation, ModeDeepExploitation},
			RequiresActive:  false,
			Availability:    ToolPlanned,
			UsesEgressProxy: false,
			Description:     "Planned Dockerfile, container image, and IaC posture analysis.",
		},
		{
			ID:              "network_scanner",
			DisplayName:     "Network Posture Scanner",
			CategoryIDs:     []string{"network", "crypto"},
			TargetTypes:     []string{"network", "web", "website"},
			SafeModes:       []AssessmentMode{ModeDeepExploitation},
			RequiresActive:  true,
			Availability:    ToolPlanned,
			UsesEgressProxy: true,
			Description:     "Planned strictly scoped port/TLS assessment restricted to isolated lab targets.",
		},
	}

	m := make(map[string]ToolDescriptor, len(items))
	for _, t := range items {
		m[t.ID] = t
	}
	return &ToolCatalog{tools: m}
}

// Get looks up a vetted tool descriptor by ID.
func (c *ToolCatalog) Get(id string) (ToolDescriptor, bool) {
	t, ok := c.tools[strings.ToLower(strings.TrimSpace(id))]
	return t, ok
}

// SelectTools deterministically selects only tools allowed by target type, approved mode,
// active-scan policy, category filter, and explicit requested allowlist.
// Unknown or forbidden requested tools fail closed with ErrToolForbidden.
func (c *ToolCatalog) SelectTools(req ToolSelectionRequest) (ToolSelectionResult, error) {
	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	if targetType == "" {
		return ToolSelectionResult{}, fmt.Errorf("%w: target_type is required", ErrInvalidAssessmentOp)
	}

	// If caller requested explicit tools, validate every single one fail-closed.
	if len(req.RequestedToolIDs) > 0 {
		res := ToolSelectionResult{}
		seen := make(map[string]struct{}, len(req.RequestedToolIDs))
		for _, rawID := range req.RequestedToolIDs {
			id := strings.ToLower(strings.TrimSpace(rawID))
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			tool, ok := c.tools[id]
			if !ok {
				return ToolSelectionResult{}, fmt.Errorf("%w: unknown or unallowlisted tool %q", ErrToolForbidden, rawID)
			}
			if reason := checkToolCompatibility(tool, targetType, req.Policy, nil); reason != "" {
				return ToolSelectionResult{}, fmt.Errorf("%w: tool %q rejected: %s", ErrToolForbidden, tool.ID, reason)
			}
			res.Selected = append(res.Selected, tool)
		}
		sort.Slice(res.Selected, func(i, j int) bool { return res.Selected[i].ID < res.Selected[j].ID })
		return res, nil
	}

	// Automatic policy-driven selection: never run every tool indiscriminately.
	catFilter := make(map[string]struct{}, len(req.CategoryIDs))
	for _, cid := range req.CategoryIDs {
		norm := strings.ToLower(strings.TrimSpace(cid))
		if norm != "" {
			catFilter[norm] = struct{}{}
		}
	}

	res := ToolSelectionResult{}
	for _, tool := range c.tools {
		if reason := checkToolCompatibility(tool, targetType, req.Policy, catFilter); reason != "" {
			res.Rejected = append(res.Rejected, ToolRejection{ToolID: tool.ID, Reason: reason})
			continue
		}
		res.Selected = append(res.Selected, tool)
	}
	sort.Slice(res.Selected, func(i, j int) bool { return res.Selected[i].ID < res.Selected[j].ID })
	sort.Slice(res.Rejected, func(i, j int) bool { return res.Rejected[i].ToolID < res.Rejected[j].ToolID })
	return res, nil
}

func checkToolCompatibility(tool ToolDescriptor, targetType string, pol PolicyDecision, catFilter map[string]struct{}) string {
	typeOK := false
	for _, tt := range tool.TargetTypes {
		if tt == targetType {
			typeOK = true
			break
		}
	}
	if !typeOK {
		return fmt.Sprintf("incompatible target_type %q", targetType)
	}

	modeOK := false
	for _, m := range tool.SafeModes {
		if m == pol.Mode {
			modeOK = true
			break
		}
	}
	if !modeOK {
		return fmt.Sprintf("disallowed in mode %s", pol.Mode)
	}

	if tool.RequiresActive && !pol.ActiveScanPermitted {
		return fmt.Sprintf("requires active scan (not permitted in %s)", pol.Mode)
	}

	if len(catFilter) > 0 {
		catOK := false
		for _, cid := range tool.CategoryIDs {
			if _, ok := catFilter[cid]; ok {
				catOK = true
				break
			}
		}
		if !catOK {
			return "does not match requested taxonomy categories"
		}
	}
	return ""
}
