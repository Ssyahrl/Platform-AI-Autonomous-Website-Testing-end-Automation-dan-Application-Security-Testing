package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
)

// NucleiClassification represents the strict E7-T03 template policy classification.
type NucleiClassification string

const (
	NucleiClassSafePassive      NucleiClassification = "SAFE_PASSIVE"
	NucleiClassSafeActive       NucleiClassification = "SAFE_ACTIVE"
	NucleiClassDeepExploitation NucleiClassification = "DEEP_EXPLOITATION"
	NucleiClassProhibited       NucleiClassification = "PROHIBITED"
)

// NucleiFindingItem represents a single scrubbed passive Nuclei finding inside worker-result.v1 items[].
type NucleiFindingItem struct {
	Tool           string `json:"tool"`
	TemplateID     string `json:"template_id"`
	Name           string `json:"name"`
	Severity       string `json:"severity"`
	MatchedAt      string `json:"matched_at"`
	Method         string `json:"method"`
	MatcherName    string `json:"matcher_name"`
	Description    string `json:"description"`
	Remediation    string `json:"remediation"`
	Classification struct {
		CWEID any `json:"cwe-id"`
		CVEID any `json:"cve-id"`
	} `json:"classification"`
	Extracted []string `json:"extracted"`
}

// NucleiIngestSummary summarizes persisted passive Nuclei findings and duplicate skips.
type NucleiIngestSummary struct {
	Inserted   int `json:"inserted"`
	Duplicates int `json:"duplicates"`
	Skipped    int `json:"skipped"`
}

// MapNucleiSeverity translates Nuclei severity strings to SENTRIQ severity constants.
func MapNucleiSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return securityfinding.SeverityCritical
	case "high":
		return securityfinding.SeverityHigh
	case "medium":
		return securityfinding.SeverityMedium
	case "low":
		return securityfinding.SeverityLow
	default:
		return securityfinding.SeverityInformational
	}
}

func firstStringFromAny(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// ConvertNucleiItemToAssessmentFinding normalizes one passive Nuclei finding through
// secassessment.NormalizeAndVerifyFinding. All unverified Nuclei findings remain POTENTIAL
// and are NEVER automatically promoted to CONFIRMED.
func ConvertNucleiItemToAssessmentFinding(
	projectID, executionJobID, executionResultID string,
	item NucleiFindingItem,
	evidenceRefs []string,
) (secassessment.AssessmentFinding, error) {
	tid := strings.TrimSpace(item.TemplateID)
	if tid == "" {
		return secassessment.AssessmentFinding{}, fmt.Errorf("%w: Nuclei finding missing template_id", ErrInvalidResultPayload)
	}
	matched := strings.TrimSpace(item.MatchedAt)
	if matched == "" {
		return secassessment.AssessmentFinding{}, fmt.Errorf("%w: Nuclei finding missing matched_at", ErrInvalidResultPayload)
	}
	title := strings.TrimSpace(item.Name)
	if title == "" {
		title = "Nuclei Finding " + tid
	}
	method := strings.ToUpper(strings.TrimSpace(item.Method))
	if method == "" {
		method = "GET"
	}

	var taxRefs []secassessment.FrameworkReference
	if cwe := firstStringFromAny(item.Classification.CWEID); cwe != "" {
		if !strings.HasPrefix(strings.ToUpper(cwe), "CWE-") {
			cwe = "CWE-" + cwe
		}
		taxRefs = append(taxRefs, secassessment.FrameworkReference{
			Framework: secassessment.FrameworkMITRECWE,
			Code:      cwe,
		})
	}
	if cve := firstStringFromAny(item.Classification.CVEID); cve != "" {
		taxRefs = append(taxRefs, secassessment.FrameworkReference{
			Framework: secassessment.FrameworkCVE,
			Code:      strings.ToUpper(cve),
		})
	}
	// Derive OWASP mapping strictly from verified E7-T04-1 vulnintel registry when CWE is present.
	// Never blindly force A05:2021 when scanner evidence does not support it.
	if cwe := firstStringFromAny(item.Classification.CWEID); cwe != "" {
		if !strings.HasPrefix(strings.ToUpper(cwe), "CWE-") {
			cwe = "CWE-" + cwe
		}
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

	snippet := ""
	if len(item.Extracted) > 0 {
		snippet = strings.Join(item.Extracted, "; ")
	}
	if snippet == "" && strings.TrimSpace(item.MatcherName) != "" {
		snippet = "matcher=" + strings.TrimSpace(item.MatcherName)
	}
	if snippet == "" {
		snippet = "template=" + tid
	}

	return secassessment.NormalizeAndVerifyFinding(secassessment.AssessmentFinding{
		ProjectID:          projectID,
		ExecutionJobID:     executionJobID,
		ExecutionResultID:  executionResultID,
		CategoryID:         "misconfiguration",
		TaxonomyRefs:       taxRefs,
		ToolID:             securityfinding.ToolNuclei,
		RuleOrTemplateID:   tid,
		Title:              title,
		Description:        item.Description,
		AffectedAsset:      matched,
		HTTPMethod:         method,
		Severity:           MapNucleiSeverity(item.Severity),
		Confidence:         securityfinding.ConfidenceMedium, // Never auto-Confirmed.
		VerificationMethod: "nuclei_safe_passive_template",
		EvidenceRefs:       evidenceRefs,
		EvidenceSnippet:    snippet,
		DemonstratedImpact: "",
		Remediation:        item.Remediation,
		VerificationStatus: secassessment.VerificationPotential,
	})
}

// PersistNucleiFindingsFromResult parses scrubbed passive Nuclei items from worker-result.v1,
// normalizes/redacts each through secassessment.NormalizeAndVerifyFinding, deduplicates by
// deterministic SHA-256 fingerprint, persists via securityfinding.Repository.UpsertTx, and
// emits an append-only audit event.
func PersistNucleiFindingsFromResult(
	ctx context.Context,
	db *sql.DB,
	auditSvc interface {
		RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	},
	job Job,
	executionResultID string,
	rawResult []byte,
) (NucleiIngestSummary, error) {
	if db == nil {
		return NucleiIngestSummary{}, errors.New("nuclei ingestion: nil database")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return NucleiIngestSummary{}, err
	}
	defer func() { _ = tx.Rollback() }()
	sum, err := PersistNucleiFindingsFromResultTx(ctx, tx, db, auditSvc, job, executionResultID, rawResult)
	if err != nil {
		return NucleiIngestSummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return NucleiIngestSummary{}, err
	}
	return sum, nil
}

// PersistNucleiFindingsFromResultTx persists passive Nuclei findings atomically within tx.
func PersistNucleiFindingsFromResultTx(
	ctx context.Context,
	tx *sql.Tx,
	db *sql.DB,
	auditSvc interface {
		RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	},
	job Job,
	executionResultID string,
	rawResult []byte,
) (NucleiIngestSummary, error) {
	if tx == nil {
		return NucleiIngestSummary{}, ErrNilTx
	}
	if job.WorkerType != WorkerNuclei || job.Module != ModuleSecurity {
		return NucleiIngestSummary{}, fmt.Errorf("%w: PersistNucleiFindingsFromResult requires security/nuclei job", ErrScopeViolation)
	}

	var envelope struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rawResult, &envelope); err != nil {
		return NucleiIngestSummary{}, fmt.Errorf("%w: invalid Nuclei result JSON: %v", ErrInvalidResultPayload, err)
	}

	var evidenceRefs []string
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text
		  FROM evidence
		 WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND evidence_type = 'nuclei_jsonl'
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
		return NucleiIngestSummary{}, err
	}

	summary := NucleiIngestSummary{}
	var intelSummary secassessment.EnrichmentSummary
	intelReg, _ := DefaultVulnIntelRegistry()
	seenFP := make(map[string]struct{}, len(envelope.Items))

	for _, rawItem := range envelope.Items {
		var item NucleiFindingItem
		if err := json.Unmarshal(rawItem, &item); err != nil {
			summary.Skipped++
			continue
		}
		if item.Tool != "" && !strings.EqualFold(item.Tool, securityfinding.ToolNuclei) {
			summary.Skipped++
			continue
		}
		cand, err := ConvertNucleiItemToAssessmentFinding(job.ProjectID, job.ID, executionResultID, item, evidenceRefs)
		if err != nil {
			summary.Skipped++
			continue
		}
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
			return NucleiIngestSummary{}, err
		}
		if inserted {
			summary.Inserted++
		} else {
			summary.Duplicates++
		}
		accumulateVulnIntelAudit(intelReg, cand, &intelSummary)
	}

	if auditSvc != nil {
		projID := job.ProjectID
		if _, err := auditSvc.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  "security_finding.nuclei_passive_ingested",
			EntityType: "execution_result",
			EntityID:   executionResultID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id": job.ID,
				"worker_type":      WorkerNuclei,
				"scan_mode":        "passive",
				"inserted":         summary.Inserted,
				"duplicates":       summary.Duplicates,
				"skipped":          summary.Skipped,
				"evidence_count":   len(evidenceRefs),
				"vulnintel":        vulnIntelAuditMetadata(intelSummary),
			},
		}); err != nil {
			return NucleiIngestSummary{}, err
		}
	}

	return summary, nil
}
