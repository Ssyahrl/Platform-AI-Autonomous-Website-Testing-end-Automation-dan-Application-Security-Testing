package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
)

// ZAPAlertInstance represents a single in-scope alert occurrence emitted by workers/security-zap.
type ZAPAlertInstance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Evidence string `json:"evidence"`
}

// ZAPAlertItem represents a normalized passive ZAP alert entry inside worker-result.v1 items[].
type ZAPAlertItem struct {
	Tool       string             `json:"tool"`
	PluginID   string             `json:"pluginid"`
	AlertRef   string             `json:"alertRef"`
	Name       string             `json:"name"`
	RiskCode   string             `json:"riskcode"`
	Confidence string             `json:"confidence"`
	CWEID      string             `json:"cweid"`
	WASCID     string             `json:"wascid"`
	Desc       string             `json:"desc"`
	Solution   string             `json:"solution"`
	Instances  []ZAPAlertInstance `json:"instances"`
}

// ZAPIngestSummary summarizes persisted passive ZAP findings and duplicate skips.
type ZAPIngestSummary struct {
	Inserted   int `json:"inserted"`
	Duplicates int `json:"duplicates"`
	Skipped    int `json:"skipped"`
}

// BuildZAPSeedURLsFromInventory imports authorized IN_SCOPE page URLs from E6-T02b/E6-T02c
// discovery inventory for passive ZAP assessment, dropping OUT_OF_SCOPE and duplicate entries.
func BuildZAPSeedURLsFromInventory(pages []exploration.DiscoveredPage, maxURLs int) []string {
	if maxURLs <= 0 {
		maxURLs = 50
	}
	seen := make(map[string]struct{}, len(pages))
	out := make([]string, 0, min(maxURLs, len(pages)))
	for _, p := range pages {
		if !strings.EqualFold(strings.TrimSpace(p.ScopeStatus), "IN_SCOPE") {
			continue
		}
		u := strings.TrimSpace(p.CanonicalURL)
		if u == "" || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
		if len(out) >= maxURLs {
			break
		}
	}
	return out
}

// MapZAPRiskToSeverity translates ZAP riskcode ("0".."3") to SENTRIQ severity constants.
func MapZAPRiskToSeverity(riskCode string) string {
	switch strings.TrimSpace(riskCode) {
	case "3":
		return securityfinding.SeverityHigh
	case "2":
		return securityfinding.SeverityMedium
	case "1":
		return securityfinding.SeverityLow
	default:
		return securityfinding.SeverityInformational
	}
}

// MapZAPConfidenceToConfidence translates ZAP confidence ("0".."3") to SENTRIQ confidence.
// Passive scanner alerts are NEVER automatically promoted to ConfidenceConfirmed.
func MapZAPConfidenceToConfidence(confCode string) string {
	switch strings.TrimSpace(confCode) {
	case "3":
		return securityfinding.ConfidenceHigh
	case "2":
		return securityfinding.ConfidenceMedium
	case "0":
		return securityfinding.ConfidenceFalsePositive
	default:
		return securityfinding.ConfidenceLow
	}
}

// ConvertZAPAlertToAssessmentFindings converts one passive ZAP alert and its in-scope instances
// into normalized, redacted, POTENTIAL secassessment findings (never auto-CONFIRMED).
func ConvertZAPAlertToAssessmentFindings(
	projectID, executionJobID, executionResultID string,
	alert ZAPAlertItem,
	evidenceRefs []string,
) ([]secassessment.AssessmentFinding, error) {
	ruleID := strings.TrimSpace(alert.PluginID)
	if ruleID == "" {
		ruleID = strings.TrimSpace(alert.AlertRef)
	}
	if ruleID == "" {
		return nil, fmt.Errorf("%w: ZAP alert missing pluginid/alertRef", ErrInvalidResultPayload)
	}
	title := strings.TrimSpace(alert.Name)
	if title == "" {
		title = "ZAP Alert " + ruleID
	}

	var taxRefs []secassessment.FrameworkReference
	cwe := strings.TrimSpace(alert.CWEID)
	if cwe != "" && cwe != "-1" && cwe != "0" {
		if !strings.HasPrefix(strings.ToUpper(cwe), "CWE-") {
			cwe = "CWE-" + cwe
		}
		taxRefs = append(taxRefs, secassessment.FrameworkReference{
			Framework: secassessment.FrameworkMITRECWE,
			Code:      cwe,
		})
	}
	// Derive OWASP mapping strictly from verified E7-T04-1 vulnintel registry when CWE is present.
	// Never blindly force A05:2021 when scanner evidence does not support it.
	if cwe != "" {
		if reg, rErr := DefaultVulnIntelRegistry(); rErr == nil && reg != nil {
			if hits := reg.LookupByCWE(cwe); len(hits) > 0 {
				for _, om := range hits[0].OWASPMappings {
					if om.Framework == "OWASP_TOP10" && om.ReviewStatus == "VERIFIED" {
						taxRefs = append(taxRefs, secassessment.FrameworkReference{
							Framework: secassessment.FrameworkOWASPTop10,
							Code:      om.Identifier,
						})
						break
					}
				}
			}
		}
	}

	sev := MapZAPRiskToSeverity(alert.RiskCode)
	conf := MapZAPConfidenceToConfidence(alert.Confidence)

	out := make([]secassessment.AssessmentFinding, 0, len(alert.Instances))
	for _, inst := range alert.Instances {
		uri := strings.TrimSpace(inst.URI)
		if uri == "" {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(inst.Method))
		if method == "" {
			method = "GET"
		}
		norm, err := secassessment.NormalizeAndVerifyFinding(secassessment.AssessmentFinding{
			ProjectID:          projectID,
			ExecutionJobID:     executionJobID,
			ExecutionResultID:  executionResultID,
			CategoryID:         "misconfiguration",
			TaxonomyRefs:       taxRefs,
			ToolID:             securityfinding.ToolZAP,
			RuleOrTemplateID:   ruleID,
			Title:              title,
			Description:        alert.Desc,
			AffectedAsset:      uri,
			HTTPMethod:         method,
			AffectedParameter:  inst.Param,
			Severity:           sev,
			Confidence:         conf,
			VerificationMethod: "zap_passive_scan",
			EvidenceRefs:       evidenceRefs,
			EvidenceSnippet:    inst.Evidence,
			DemonstratedImpact: "", // Passive alerts are unverified candidates; impact requires safe verification.
			Remediation:        alert.Solution,
			VerificationStatus: secassessment.VerificationPotential,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

// PersistZAPFindingsFromResult parses passive ZAP alerts from a validated worker-result.v1 JSON
// payload, normalizes/redacts each via secassessment.NormalizeAndVerifyFinding, deduplicates by
// fingerprint, and persists idempotently into PostgreSQL security_findings via UpsertTx.
func PersistZAPFindingsFromResult(
	ctx context.Context,
	db *sql.DB,
	auditSvc interface {
		RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	},
	job Job,
	executionResultID string,
	rawResult []byte,
) (ZAPIngestSummary, error) {
	if db == nil {
		return ZAPIngestSummary{}, errors.New("zap ingestion: nil database")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ZAPIngestSummary{}, err
	}
	defer func() { _ = tx.Rollback() }()
	sum, err := PersistZAPFindingsFromResultTx(ctx, tx, db, auditSvc, job, executionResultID, rawResult)
	if err != nil {
		return ZAPIngestSummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return ZAPIngestSummary{}, err
	}
	return sum, nil
}

// PersistZAPFindingsFromResultTx persists passive ZAP findings atomically within an active
// PostgreSQL transaction so findings, evidence, execution_results, and job finalization commit
// or roll back together.
func PersistZAPFindingsFromResultTx(
	ctx context.Context,
	tx *sql.Tx,
	db *sql.DB,
	auditSvc interface {
		RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	},
	job Job,
	executionResultID string,
	rawResult []byte,
) (ZAPIngestSummary, error) {
	if tx == nil {
		return ZAPIngestSummary{}, ErrNilTx
	}
	if job.WorkerType != WorkerZAP || job.Module != ModuleSecurity {
		return ZAPIngestSummary{}, fmt.Errorf("%w: PersistZAPFindingsFromResult requires security/zap job", ErrScopeViolation)
	}

	var envelope struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rawResult, &envelope); err != nil {
		return ZAPIngestSummary{}, fmt.Errorf("%w: invalid ZAP result JSON: %v", ErrInvalidResultPayload, err)
	}

	// Collect real zap_report evidence IDs visible inside tx for atomic provenance.
	var evidenceRefs []string
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text
		  FROM evidence
		 WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND evidence_type = 'zap_report'
		 ORDER BY created_at ASC`,
		job.ProjectID, executionResultID,
	)
	if err == nil {
		for rows.Next() {
			var evID string
			if sErr := rows.Scan(&evID); sErr == nil && evID != "" {
				evidenceRefs = append(evidenceRefs, evID)
			}
		}
		_ = rows.Close()
	}

	repo, err := securityfinding.NewRepository(db)
	if err != nil {
		return ZAPIngestSummary{}, err
	}

	summary := ZAPIngestSummary{}
	var intelSummary secassessment.EnrichmentSummary
	intelReg, _ := DefaultVulnIntelRegistry()
	seenFP := make(map[string]struct{}, len(envelope.Items))

	for _, rawItem := range envelope.Items {
		var item ZAPAlertItem
		if err := json.Unmarshal(rawItem, &item); err != nil {
			summary.Skipped++
			continue
		}
		if item.Tool != "" && !strings.EqualFold(item.Tool, securityfinding.ToolZAP) {
			summary.Skipped++
			continue
		}
		candidates, err := ConvertZAPAlertToAssessmentFindings(job.ProjectID, job.ID, executionResultID, item, evidenceRefs)
		if err != nil {
			summary.Skipped++
			continue
		}
		for _, cand := range candidates {
			if _, dup := seenFP[cand.Fingerprint]; dup {
				summary.Duplicates++
				continue
			}
			seenFP[cand.Fingerprint] = struct{}{}

			createIn, err := secassessment.ToSecurityFindingInput(cand)
			if err != nil {
				summary.Skipped++
				continue
			}
			_, inserted, err := repo.UpsertTx(ctx, tx, createIn)
			if err != nil {
				return ZAPIngestSummary{}, err
			}
			if inserted {
				summary.Inserted++
			} else {
				summary.Duplicates++
			}
			accumulateVulnIntelAudit(intelReg, cand, &intelSummary)
		}
	}

	if auditSvc != nil {
		projID := job.ProjectID
		if _, err := auditSvc.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  "security_finding.zap_passive_ingested",
			EntityType: "execution_result",
			EntityID:   executionResultID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id": job.ID,
				"worker_type":      WorkerZAP,
				"scan_mode":        "passive",
				"inserted":         summary.Inserted,
				"duplicates":       summary.Duplicates,
				"skipped":          summary.Skipped,
				"evidence_count":   len(evidenceRefs),
				"vulnintel":        vulnIntelAuditMetadata(intelSummary),
			},
		}); err != nil {
			return ZAPIngestSummary{}, err
		}
	}

	return summary, nil
}
