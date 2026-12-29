package execution

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/sca"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	"github.com/sentriq/sentriq/services/ai-orchestrator/agents"
)

const (
	hostSCAReportFileName = "sca-report.json"
	hostSCAReportRelPath  = "host-sca/sca-report.json"
	hostASTContextRelPath = "host-ast/ast-context.json"
	scaAnalyzerSource     = "sca_offline"
)

// resolveSCAVulnDBPath returns the configured local advisory DB path or locates the repository seed DB.
func resolveSCAVulnDBPath(configured string) string {
	if p := strings.TrimSpace(configured); p != "" {
		return p
	}
	for _, cand := range []string{
		"workers/source-audit/rules/sca-local-db.json",
		filepath.Join("..", "..", "workers", "source-audit", "rules", "sca-local-db.json"),
		filepath.Join("..", "..", "..", "..", "workers", "source-audit", "rules", "sca-local-db.json"),
	} {
		if st, err := os.Lstat(cand); err == nil && st.Mode().IsRegular() {
			return cand
		}
	}
	return ""
}

// runHostSideSCAScan executes the strictly offline, read-only SCA dependency scanner on the
// host-acquired repository snapshot and persists the structured JSON report in host-only workDir
// (never inside the container-writable /work/out directory).
func runHostSideSCAScan(workDir, repoDir, configuredDBPath, expectedDBSHA256 string) (sca.ScanResult, string, error) {
	dbPath := resolveSCAVulnDBPath(configuredDBPath)
	res, err := sca.ScanRepository(sca.ScanOptions{
		RepoDir:          repoDir,
		VulnDBPath:       dbPath,
		ExpectedDBSHA256: expectedDBSHA256,
	})
	if err != nil {
		return sca.ScanResult{}, "", err
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return sca.ScanResult{}, "", err
	}
	reportPath := filepath.Join(workDir, hostSCAReportFileName)
	if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
		return sca.ScanResult{}, "", err
	}
	return res, reportPath, nil
}

// astFindingContextRecord stores bounded, redacted AST & cross-file relations for one worker finding.
type astFindingContextRecord struct {
	Tool      string                     `json:"tool"`
	RuleID    string                     `json:"rule_id"`
	FilePath  string                     `json:"file_path"`
	LineStart int                        `json:"line_start"`
	LineEnd   int                        `json:"line_end"`
	Context   agents.CodeContextSnapshot `json:"context"`
}

func buildHostASTContextArtifact(repoDir string, rawItems []json.RawMessage) ([]byte, []astFindingContextRecord) {
	if strings.TrimSpace(repoDir) == "" || len(rawItems) == 0 {
		return nil, nil
	}
	if st, err := os.Stat(repoDir); err != nil || !st.IsDir() {
		return nil, nil
	}
	records := make([]astFindingContextRecord, 0, len(rawItems))
	for _, rawItem := range rawItems {
		var item SourceAuditItem
		if err := json.Unmarshal(rawItem, &item); err != nil {
			continue
		}
		tool := strings.ToLower(strings.TrimSpace(item.Tool))
		if tool != "semgrep" && tool != "gitleaks" {
			continue
		}
		ls := item.LineStart
		if ls < 1 {
			ls = 1
		}
		le := item.LineEnd
		if le < ls {
			le = ls
		}
		snap := agents.ExtractBoundedCodeContext(repoDir, item.FilePath, ls, le, tool)
		records = append(records, astFindingContextRecord{
			Tool:      tool,
			RuleID:    strings.TrimSpace(item.RuleID),
			FilePath:  filepath.ToSlash(strings.TrimSpace(item.FilePath)),
			LineStart: ls,
			LineEnd:   le,
			Context:   snap,
		})
	}
	if len(records) == 0 {
		return nil, nil
	}
	raw, err := json.MarshalIndent(map[string]any{
		"schema_version": "sentriq.source_audit.ast_context.v1",
		"offline_only":   true,
		"read_only":      true,
		"items":          records,
	}, "", "  ")
	if err != nil {
		return nil, nil
	}
	return raw, records
}

func loadOrRunHostSCAReport(m *Manager, workDir, repoDir string) (*sca.ScanResult, []byte) {
	reportPath := filepath.Join(workDir, hostSCAReportFileName)
	if raw, err := os.ReadFile(reportPath); err == nil && len(raw) > 0 { // #nosec G304 -- host-only execution workspace file
		var parsed sca.ScanResult
		if uErr := json.Unmarshal(raw, &parsed); uErr == nil {
			return &parsed, raw
		}
	}
	if st, err := os.Stat(repoDir); err != nil || !st.IsDir() {
		return nil, nil
	}
	res, _, err := runHostSideSCAScan(workDir, repoDir, m.cfg.SCAVulnDBPath, m.cfg.SCAVulnDBSHA256)
	if err != nil {
		m.logger.Warn("host_sca_scan_failed", slog.String("error", err.Error()))
		return nil, nil
	}
	raw, mErr := json.MarshalIndent(res, "", "  ")
	if mErr != nil {
		return &res, nil
	}
	return &res, raw
}

// persistHostSideSCAAndAST persists offline SCA findings into source_audit_findings and enriches
// persisted Semgrep/Gitleaks rows with bounded redacted AST/cross-file summaries after worker ingestion.
func persistHostSideSCAAndAST(
	ctx context.Context,
	m *Manager,
	job Job,
	executionResultID string,
	scaRes *sca.ScanResult,
	astRecords []astFindingContextRecord,
) {
	if m == nil || m.svc == nil || m.svc.db == nil {
		return
	}
	db := m.svc.db
	if scaRes != nil {
		persistHostSCAFindings(ctx, db, m.svc.audit, m.logger, job, executionResultID, scaRes)
	}
	if len(astRecords) > 0 {
		enrichPersistedFindingsWithASTSummary(ctx, db, m.svc.audit, m.logger, job, executionResultID, astRecords)
	}
}

func persistHostSCAFindings(
	ctx context.Context,
	db *sql.DB,
	auditSvc AuditRecorder,
	logger *slog.Logger,
	job Job,
	executionResultID string,
	scaRes *sca.ScanResult,
) {
	var targetID *string
	var tid string
	if qErr := db.QueryRowContext(ctx,
		`SELECT target_id::text FROM test_plans WHERE id = $1::uuid AND project_id = $2::uuid`,
		job.TestPlanID, job.ProjectID,
	).Scan(&tid); qErr == nil && tid != "" {
		targetID = &tid
	}

	commitSHA := strings.Repeat("0", 40)
	var existingCommit string
	if qErr := db.QueryRowContext(ctx,
		`SELECT commit_sha FROM source_audit_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid LIMIT 1`,
		job.ProjectID, executionResultID,
	).Scan(&existingCommit); qErr == nil && len(existingCommit) == 40 {
		commitSHA = existingCommit
	} else {
		var rawParams []byte
		if qErr := db.QueryRowContext(ctx,
			`SELECT parameters_json FROM test_plans WHERE id = $1::uuid AND project_id = $2::uuid`,
			job.TestPlanID, job.ProjectID,
		).Scan(&rawParams); qErr == nil && len(rawParams) > 0 {
			var p map[string]any
			if json.Unmarshal(rawParams, &p) == nil {
				if c, ok := p["commit_sha"].(string); ok && len(strings.TrimSpace(c)) == 40 {
					commitSHA = strings.ToLower(strings.TrimSpace(c))
				}
			}
		}
	}

	repo, err := sourceaudit.NewRepository(db)
	if err != nil {
		return
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()

	limNote := ""
	if len(scaRes.Limitations) > 0 {
		limNote = " Limitations: " + strings.Join(scaRes.Limitations, "; ")
	}
	inserted, dups := 0, 0
	for _, f := range scaRes.Findings {
		relPath, pErr := validateSafeRepoRelPath(f.SourceFile)
		if pErr != nil {
			continue
		}
		var linePtr *int
		if f.Line >= 1 {
			ln := f.Line
			linePtr = &ln
		}
		fpRaw := fmt.Sprintf("sca_offline|%s|%s|%s|%s|%s", job.ProjectID, commitSHA, relPath, f.Package, f.AdvisoryID)
		fpSum := sha256.Sum256([]byte(fpRaw))
		fpHex := hex.EncodeToString(fpSum[:])
		remed := "Upgrade dependency to a patched version."
		if strings.TrimSpace(f.FixedVersion) != "" {
			remed = fmt.Sprintf("Upgrade %s to >= %s.", f.Package, f.FixedVersion)
		}
		rationale := fmt.Sprintf("[sca_status=%s] [db_status=%s] [db_version=%s] [offline_only=true] %s (%s %s < %s).%s",
			scaRes.Status, scaRes.DBMetadata.Status, scaRes.DBMetadata.DBVersion,
			f.Summary, f.Package, f.Installed, f.AffectedBelow, limNote)

		_, wasInserted, uErr := repo.UpsertTx(ctx, tx, sourceaudit.CreateInput{
			ProjectID:           job.ProjectID,
			ExecutionResultID:   executionResultID,
			TargetID:            targetID,
			CommitSHA:           commitSHA,
			AnalyzerSource:      scaAnalyzerSource,
			FindingCategory:     sourceaudit.CategoryDependencyRisk,
			Verdict:             sourceaudit.VerdictNeedsValidation,
			Severity:            nil, // chk_src_audit_verdict_severity
			Title:               fmt.Sprintf("Vulnerable dependency %s %s (%s)", f.Package, f.Installed, f.AdvisoryID),
			Rationale:           strings.TrimSpace(rationale),
			FilePath:            relPath,
			LineStart:           linePtr,
			LineEnd:             linePtr,
			CodeSnippetRedacted: fmt.Sprintf("%s %s", f.Package, f.Installed),
			Remediation:         remed,
			Fingerprint:         &fpHex,
		})
		if uErr != nil {
			logger.Warn("host_sca_finding_upsert_failed", slog.String("advisory", f.AdvisoryID), slog.String("error", uErr.Error()))
			return
		}
		if wasInserted {
			inserted++
		} else {
			dups++
		}
	}

	if auditSvc != nil {
		projID := job.ProjectID
		_, _ = auditSvc.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  "source_audit.sca_ingested",
			EntityType: "execution_result",
			EntityID:   executionResultID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id": job.ID,
				"offline_only":     scaRes.OfflineOnly,
				"read_only":        scaRes.ReadOnly,
				"scan_status":      scaRes.Status,
				"db_status":        scaRes.DBMetadata.Status,
				"db_version":       scaRes.DBMetadata.DBVersion,
				"db_sha256":        scaRes.DBMetadata.SHA256,
				"advisory_count":   scaRes.DBMetadata.AdvisoryCount,
				"dependency_count": len(scaRes.Dependencies),
				"inserted":         inserted,
				"duplicates":       dups,
				"result_sha256":    scaRes.ResultSHA256,
				"limitations":      scaRes.Limitations,
			},
		})
	}
	if err := tx.Commit(); err != nil {
		logger.Warn("host_sca_commit_failed", slog.String("execution_id", job.ID), slog.String("error", err.Error()))
	}
}

func enrichPersistedFindingsWithASTSummary(
	ctx context.Context,
	db *sql.DB,
	auditSvc AuditRecorder,
	logger *slog.Logger,
	job Job,
	executionResultID string,
	records []astFindingContextRecord,
) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()

	enriched, incomplete := 0, 0
	for _, rec := range records {
		if !rec.Context.ContextComplete {
			incomplete++
		}
		summary := fmt.Sprintf("[ast_context lang=%s complete=%t func=%s related=%d sources=%d sinks=%d sanitizers=%d]",
			rec.Context.Language, rec.Context.ContextComplete, rec.Context.EnclosingFunction,
			len(rec.Context.RelatedFiles), len(rec.Context.Sources), len(rec.Context.Sinks), len(rec.Context.Sanitizers))
		res, uErr := tx.ExecContext(ctx, `
			UPDATE source_audit_findings
			   SET rationale = CASE
			         WHEN POSITION('[ast_context ' IN rationale) > 0 THEN rationale
			         ELSE rationale || ' ' || $1
			       END
			 WHERE project_id = $2::uuid
			   AND execution_result_id = $3::uuid
			   AND analyzer_source = $4
			   AND file_path = $5
			   AND COALESCE(line_start, 1) = $6`,
			summary, job.ProjectID, executionResultID, rec.Tool, rec.FilePath, rec.LineStart,
		)
		if uErr == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				enriched += int(n)
			}
		}
	}
	if auditSvc != nil {
		projID := job.ProjectID
		_, _ = auditSvc.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  "source_audit.ast_context_enriched",
			EntityType: "execution_result",
			EntityID:   executionResultID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id":  job.ID,
				"findings_enriched": enriched,
				"incomplete_count":  incomplete,
				"records_total":     len(records),
			},
		})
	}
	if err := tx.Commit(); err != nil {
		logger.Warn("host_ast_enrich_commit_failed", slog.String("execution_id", job.ID), slog.String("error", err.Error()))
	}
}
