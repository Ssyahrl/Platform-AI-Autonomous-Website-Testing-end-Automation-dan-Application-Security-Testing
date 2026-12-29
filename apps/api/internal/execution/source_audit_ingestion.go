package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

// SourceAuditItem mirrors a normalized Gitleaks/Semgrep finding emitted by workers/source-audit.
type SourceAuditItem struct {
	Tool            string `json:"tool"`
	RuleID          string `json:"rule_id"`
	Category        string `json:"category"`
	Severity        string `json:"severity"`
	Title           string `json:"title"`
	Description     string `json:"description"`
	FilePath        string `json:"file_path"`
	LineStart       int    `json:"line_start"`
	LineEnd         int    `json:"line_end"`
	SnippetRedacted string `json:"snippet_redacted"`
	CWEID           string `json:"cwe_id"`
	OWASPCategory   string `json:"owasp_category"`
	Remediation     string `json:"remediation"`
	CommitSHA       string `json:"commit_sha"`
}

// SourceAuditIngestSummary summarizes persisted source_audit_findings and duplicate skips.
type SourceAuditIngestSummary struct {
	Inserted   int `json:"inserted"`
	Duplicates int `json:"duplicates"`
	Skipped    int `json:"skipped"`
}

func validateSafeRepoRelPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || strings.ContainsRune(p, 0) || strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: invalid source file path %q", ErrScopeViolation, raw)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") || strings.Contains(clean, "..") {
		return "", fmt.Errorf("%w: traversal in source file path %q", ErrScopeViolation, raw)
	}
	return clean, nil
}

// ConvertSourceAuditItem normalizes one Gitleaks/Semgrep item through secassessment.NormalizeAndVerifyFinding
// (strictly POTENTIAL — never CONFIRMED — with redacted snippet and deterministic SHA-256 fingerprint)
// and bridges it cleanly into sourceaudit.CreateInput for PostgreSQL source_audit_findings.
func ConvertSourceAuditItem(
	projectID, executionJobID, executionResultID string,
	targetID *string,
	item SourceAuditItem,
	evidenceRefs []string,
) (secassessment.AssessmentFinding, sourceaudit.CreateInput, error) {
	tool := strings.ToLower(strings.TrimSpace(item.Tool))
	if tool != "gitleaks" && tool != "semgrep" {
		return secassessment.AssessmentFinding{}, sourceaudit.CreateInput{}, fmt.Errorf("%w: unsupported source audit tool %q", ErrInvalidResultPayload, item.Tool)
	}
	relPath, err := validateSafeRepoRelPath(item.FilePath)
	if err != nil {
		return secassessment.AssessmentFinding{}, sourceaudit.CreateInput{}, err
	}
	ruleID := strings.TrimSpace(item.RuleID)
	if ruleID == "" {
		return secassessment.AssessmentFinding{}, sourceaudit.CreateInput{}, fmt.Errorf("%w: source audit item missing rule_id", ErrInvalidResultPayload)
	}
	sev := strings.TrimSpace(item.Severity)
	if !securityfinding.IsValidSeverity(sev) {
		sev = securityfinding.SeverityMedium
	}
	cat := strings.TrimSpace(item.Category)
	switch cat {
	case sourceaudit.CategoryHardcodedSecret, sourceaudit.CategoryRiskyPattern, sourceaudit.CategorySecurityConfig, sourceaudit.CategoryDependencyRisk, sourceaudit.CategoryBoundaryViolation:
	default:
		if tool == "gitleaks" {
			cat = sourceaudit.CategoryHardcodedSecret
		} else {
			cat = sourceaudit.CategoryRiskyPattern
		}
	}

	commitSHA := strings.ToLower(strings.TrimSpace(item.CommitSHA))
	if len(commitSHA) != 40 {
		commitSHA = strings.Repeat("0", 40)
	}

	taxCategory := "source_code"
	if tool == "gitleaks" {
		taxCategory = "supply_chain"
	}
	var taxRefs []secassessment.FrameworkReference
	if cwe := strings.TrimSpace(item.CWEID); cwe != "" {
		if !strings.HasPrefix(strings.ToUpper(cwe), "CWE-") {
			cwe = "CWE-" + cwe
		}
		taxRefs = append(taxRefs, secassessment.FrameworkReference{Framework: secassessment.FrameworkMITRECWE, Code: cwe})
	}
	if owasp := strings.TrimSpace(item.OWASPCategory); owasp != "" {
		taxRefs = append(taxRefs, secassessment.FrameworkReference{Framework: secassessment.FrameworkOWASPTop10, Code: owasp})
	}

	snippet := item.SnippetRedacted
	if tool == "gitleaks" {
		// Defense-in-depth: never store raw secret snippets even if worker emitted extra text.
		snippet = "[REDACTED_SECRET]"
	}

	title := strings.TrimSpace(item.Title)
	if len([]rune(title)) < 3 {
		title = fmt.Sprintf("%s finding (%s)", tool, ruleID)
	}

	norm, err := secassessment.NormalizeAndVerifyFinding(secassessment.AssessmentFinding{
		ProjectID:          projectID,
		ExecutionJobID:     executionJobID,
		ExecutionResultID:  executionResultID,
		CategoryID:         taxCategory,
		TaxonomyRefs:       taxRefs,
		ToolID:             tool,
		RuleOrTemplateID:   ruleID,
		Title:              title,
		Description:        item.Description,
		AffectedAsset:      relPath,
		Severity:           sev,
		Confidence:         securityfinding.ConfidenceMedium, // Never auto-Confirmed.
		VerificationMethod: tool + "_passive_static_audit",
		EvidenceRefs:       evidenceRefs,
		EvidenceSnippet:    snippet,
		DemonstratedImpact: "",
		Remediation:        item.Remediation,
		VerificationStatus: secassessment.VerificationPotential,
	})
	if err != nil {
		return secassessment.AssessmentFinding{}, sourceaudit.CreateInput{}, err
	}

	var lineStartPtr, lineEndPtr *int
	if item.LineStart >= 1 {
		ls := item.LineStart
		lineStartPtr = &ls
		le := item.LineEnd
		if le < ls {
			le = ls
		}
		lineEndPtr = &le
	}
	fp := norm.Fingerprint
	rationale := norm.Description
	if norm.Severity != "" {
		rationale = fmt.Sprintf("[analyzer_severity=%s] %s", norm.Severity, rationale)
	}

	// Migration 00012 enforces chk_src_audit_verdict_severity: needs_validation rows must store severity = NULL
	// until validated/triaged; proposed analyzer severity is preserved in norm.Severity and rationale.
	saIn := sourceaudit.CreateInput{
		ProjectID:           projectID,
		ExecutionResultID:   executionResultID,
		TargetID:            targetID,
		CommitSHA:           commitSHA,
		AnalyzerSource:      tool,
		FindingCategory:     cat,
		Verdict:             sourceaudit.VerdictNeedsValidation, // Maps to POTENTIAL; never confirmed automatically.
		Severity:            nil,
		Title:               norm.Title,
		Rationale:           strings.TrimSpace(rationale),
		FilePath:            relPath,
		LineStart:           lineStartPtr,
		LineEnd:             lineEndPtr,
		CodeSnippetRedacted: norm.EvidenceSnippet,
		Remediation:         norm.Remediation,
		Fingerprint:         &fp,
	}
	return norm, saIn, nil
}

// PersistSourceAuditFindingsFromResult parses Gitleaks/Semgrep items, normalizes/redacts each
// via secassessment.NormalizeAndVerifyFinding, deduplicates idempotently via sourceaudit.Repository.UpsertTx,
// and records an append-only audit event.
func PersistSourceAuditFindingsFromResult(
	ctx context.Context,
	db *sql.DB,
	auditSvc interface {
		RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	},
	job Job,
	executionResultID string,
	targetID *string,
	rawResult []byte,
) (SourceAuditIngestSummary, error) {
	if db == nil {
		return SourceAuditIngestSummary{}, errors.New("source audit ingestion: nil database")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return SourceAuditIngestSummary{}, err
	}
	defer func() { _ = tx.Rollback() }()
	sum, err := PersistSourceAuditFindingsFromResultTx(ctx, tx, db, auditSvc, job, executionResultID, targetID, rawResult)
	if err != nil {
		return SourceAuditIngestSummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return SourceAuditIngestSummary{}, err
	}
	return sum, nil
}

// PersistSourceAuditFindingsFromResultTx persists source audit findings atomically within tx.
func PersistSourceAuditFindingsFromResultTx(
	ctx context.Context,
	tx *sql.Tx,
	db *sql.DB,
	auditSvc interface {
		RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	},
	job Job,
	executionResultID string,
	targetID *string,
	rawResult []byte,
) (SourceAuditIngestSummary, error) {
	if tx == nil {
		return SourceAuditIngestSummary{}, ErrNilTx
	}
	if job.WorkerType != WorkerSourceAudit || job.Module != ModuleSourceAudit {
		return SourceAuditIngestSummary{}, fmt.Errorf("%w: PersistSourceAuditFindingsFromResult requires source_audit job", ErrScopeViolation)
	}

	var envelope struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rawResult, &envelope); err != nil {
		return SourceAuditIngestSummary{}, fmt.Errorf("%w: invalid source audit result JSON: %v", ErrInvalidResultPayload, err)
	}

	var evidenceRefs []string
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text
		  FROM evidence
		 WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND evidence_type = 'static_scan_json'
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

	repo, err := sourceaudit.NewRepository(db)
	if err != nil {
		return SourceAuditIngestSummary{}, err
	}

	summary := SourceAuditIngestSummary{}
	var intelSummary secassessment.EnrichmentSummary
	intelReg, _ := DefaultVulnIntelRegistry()
	seenFP := make(map[string]struct{}, len(envelope.Items))

	for _, rawItem := range envelope.Items {
		var item SourceAuditItem
		if err := json.Unmarshal(rawItem, &item); err != nil {
			summary.Skipped++
			continue
		}
		norm, saIn, err := ConvertSourceAuditItem(job.ProjectID, job.ID, executionResultID, targetID, item, evidenceRefs)
		if err != nil {
			summary.Skipped++
			continue
		}
		if _, dup := seenFP[norm.Fingerprint]; dup {
			summary.Duplicates++
			continue
		}
		seenFP[norm.Fingerprint] = struct{}{}

		_, inserted, err := repo.UpsertTx(ctx, tx, saIn)
		if err != nil {
			return SourceAuditIngestSummary{}, err
		}
		if inserted {
			summary.Inserted++
		} else {
			summary.Duplicates++
		}
		accumulateVulnIntelAudit(intelReg, norm, &intelSummary)
	}

	if auditSvc != nil {
		projID := job.ProjectID
		if _, err := auditSvc.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  "source_audit_finding.passive_ingested",
			EntityType: "execution_result",
			EntityID:   executionResultID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id": job.ID,
				"worker_type":      WorkerSourceAudit,
				"inserted":         summary.Inserted,
				"duplicates":       summary.Duplicates,
				"skipped":          summary.Skipped,
				"evidence_count":   len(evidenceRefs),
				"vulnintel":        vulnIntelAuditMetadata(intelSummary),
			},
		}); err != nil {
			return SourceAuditIngestSummary{}, err
		}
	}

	return summary, nil
}
