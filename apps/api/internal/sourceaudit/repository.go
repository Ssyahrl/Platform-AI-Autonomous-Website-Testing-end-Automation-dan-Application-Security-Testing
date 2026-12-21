package sourceaudit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
)

const findingReturningColumns = `
    id::text,
    project_id::text,
    execution_result_id::text,
    target_id::text,
    commit_sha,
    analyzer_source,
    finding_category,
    verdict,
    severity,
    title,
    rationale,
    file_path,
    line_start,
    line_end,
    code_snippet_redacted,
    remediation,
    status,
    triage_note,
    fingerprint,
    created_at,
    updated_at`

type ProjectOwnerState struct {
	OwnerID string
	Status  string
}

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

func (r *Repository) GetProjectOwnerState(ctx context.Context, projectID string) (ProjectOwnerState, error) {
	var st ProjectOwnerState
	err := r.db.QueryRowContext(ctx, `
SELECT created_by::text, status
FROM projects
WHERE id = $1::uuid`, projectID).Scan(&st.OwnerID, &st.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("query sourceaudit project owner: %w", err)
	}
	return st, nil
}

func (r *Repository) GetFindingOwnerID(ctx context.Context, findingID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM source_audit_findings saf
JOIN projects p ON p.id = saf.project_id
WHERE saf.id = $1::uuid`, findingID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup sourceaudit owner: %w", err)
	}
	return ownerID, nil
}

func (r *Repository) UpsertTx(ctx context.Context, tx *sql.Tx, in CreateInput) (Finding, bool, error) {
	if tx == nil {
		return Finding{}, false, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO source_audit_findings (
    project_id, execution_result_id, target_id, commit_sha, analyzer_source,
    finding_category, verdict, severity, title, rationale, file_path,
    line_start, line_end, code_snippet_redacted, remediation, status, fingerprint
)
VALUES (
    $1::uuid, $2::uuid, $3::uuid, $4, $5,
    $6, $7, $8, $9, $10, $11,
    $12, $13, $14, $15, 'open', $16
)
ON CONFLICT (execution_result_id, fingerprint) WHERE fingerprint IS NOT NULL
DO NOTHING
RETURNING `+findingReturningColumns,
		in.ProjectID, in.ExecutionResultID, in.TargetID, in.CommitSHA, in.AnalyzerSource,
		in.FindingCategory, in.Verdict, in.Severity, in.Title, in.Rationale, in.FilePath,
		in.LineStart, in.LineEnd, in.CodeSnippetRedacted, in.Remediation, in.Fingerprint,
	)
	f, err := scanFinding(row)
	if err == nil {
		return f, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) || in.Fingerprint == nil {
		return Finding{}, false, fmt.Errorf("upsert source_audit_finding: %w", err)
	}

	existing := tx.QueryRowContext(ctx, `
SELECT `+findingReturningColumns+`
FROM source_audit_findings
WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND fingerprint = $3
LIMIT 1`, in.ProjectID, in.ExecutionResultID, *in.Fingerprint)
	f, err = scanFinding(existing)
	if err != nil {
		return Finding{}, false, fmt.Errorf("load duplicate source_audit_finding: %w", err)
	}
	return f, false, nil
}

func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var erArg, tgtArg any
	if filter.ExecutionResultID != nil {
		erArg = *filter.ExecutionResultID
	}
	if filter.TargetID != nil {
		tgtArg = *filter.TargetID
	}
	var searchPat *string
	if filter.Search != nil {
		p := EscapeLikePattern(*filter.Search)
		searchPat = &p
	}

	const whereClause = `
WHERE saf.project_id = $1::uuid
  AND ($2::text IS NULL OR saf.verdict = $2)
  AND ($3::text IS NULL OR saf.severity = $3)
  AND ($4::text IS NULL OR saf.status = $4)
  AND ($5::text IS NULL OR saf.finding_category = $5)
  AND ($6::uuid IS NULL OR saf.execution_result_id = $6::uuid)
  AND ($7::uuid IS NULL OR saf.target_id = $7::uuid)
  AND (
      $8::text IS NULL
      OR saf.title ILIKE $8 ESCAPE '\'
      OR saf.file_path ILIKE $8 ESCAPE '\'
      OR saf.analyzer_source ILIKE $8 ESCAPE '\'
  )`

	var total, stOpen, stTriaged, stResolved, stFP int
	if err := r.db.QueryRowContext(ctx, `
SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE saf.status = 'open'),
    COUNT(*) FILTER (WHERE saf.status = 'triaged'),
    COUNT(*) FILTER (WHERE saf.status = 'resolved'),
    COUNT(*) FILTER (WHERE saf.status = 'false_positive')
FROM source_audit_findings saf `+whereClause,
		projectID, filter.Verdict, filter.Severity, filter.Status, filter.FindingCategory, erArg, tgtArg, searchPat,
	).Scan(&total, &stOpen, &stTriaged, &stResolved, &stFP); err != nil {
		return ListResult{}, fmt.Errorf("count source_audit_findings: %w", err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	rows, err := r.db.QueryContext(ctx, `
SELECT `+findingReturningColumns+`
FROM source_audit_findings saf `+whereClause+`
ORDER BY saf.created_at DESC, saf.id DESC
LIMIT $9 OFFSET $10`,
		projectID, filter.Verdict, filter.Severity, filter.Status, filter.FindingCategory, erArg, tgtArg, searchPat, filter.Limit, offset,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("list source_audit_findings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Finding, 0)
	for rows.Next() {
		f, scanErr := scanFinding(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan source_audit_finding: %w", scanErr)
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate source_audit_findings: %w", err)
	}

	return ListResult{
		Items: items,
		Summary: map[string]int{
			StatusOpen:          stOpen,
			StatusTriaged:       stTriaged,
			StatusResolved:      stResolved,
			StatusFalsePositive: stFP,
		},
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: total,
			TotalPages: totalPages,
		},
	}, nil
}

func (r *Repository) ListForExport(ctx context.Context, projectID string, filter ListFilter, maxRows int) ([]Finding, bool, error) {
	var erArg, tgtArg any
	if filter.ExecutionResultID != nil {
		erArg = *filter.ExecutionResultID
	}
	if filter.TargetID != nil {
		tgtArg = *filter.TargetID
	}
	var searchPat *string
	if filter.Search != nil {
		p := EscapeLikePattern(*filter.Search)
		searchPat = &p
	}

	rows, err := r.db.QueryContext(ctx, `
SELECT `+findingReturningColumns+`
FROM source_audit_findings saf
WHERE saf.project_id = $1::uuid
  AND ($2::text IS NULL OR saf.verdict = $2)
  AND ($3::text IS NULL OR saf.severity = $3)
  AND ($4::text IS NULL OR saf.status = $4)
  AND ($5::text IS NULL OR saf.finding_category = $5)
  AND ($6::uuid IS NULL OR saf.execution_result_id = $6::uuid)
  AND ($7::uuid IS NULL OR saf.target_id = $7::uuid)
  AND (
      $8::text IS NULL
      OR saf.title ILIKE $8 ESCAPE '\'
      OR saf.file_path ILIKE $8 ESCAPE '\'
      OR saf.analyzer_source ILIKE $8 ESCAPE '\'
  )
ORDER BY saf.created_at DESC, saf.id DESC
LIMIT $9`,
		projectID, filter.Verdict, filter.Severity, filter.Status, filter.FindingCategory, erArg, tgtArg, searchPat, maxRows+1,
	)
	if err != nil {
		return nil, false, fmt.Errorf("list source_audit_findings for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Finding, 0)
	for rows.Next() {
		f, scanErr := scanFinding(rows)
		if scanErr != nil {
			return nil, false, fmt.Errorf("scan export source_audit_finding: %w", scanErr)
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate export source_audit_findings: %w", err)
	}
	if len(items) > maxRows {
		return items[:maxRows], true, nil
	}
	return items, false, nil
}

func (r *Repository) GetDetailWithOwner(ctx context.Context, findingID string) (Detail, string, error) {
	var out Detail
	var ownerID string
	var tgtID, sev, fp, tgtName, repoURL sql.NullString
	var lineStart, lineEnd sql.NullInt32

	err := r.db.QueryRowContext(ctx, `
SELECT
    saf.id::text, saf.project_id::text, saf.execution_result_id::text, saf.target_id::text,
    saf.commit_sha, saf.analyzer_source, saf.finding_category, saf.verdict, saf.severity,
    saf.title, saf.rationale, saf.file_path, saf.line_start, saf.line_end,
    saf.code_snippet_redacted, saf.remediation, saf.status, saf.triage_note, saf.fingerprint,
    saf.created_at, saf.updated_at,
    p.created_by::text,
    pt.name, pt.repo_url
FROM source_audit_findings saf
JOIN projects p ON p.id = saf.project_id
LEFT JOIN project_targets pt ON pt.id = saf.target_id AND pt.project_id = saf.project_id
WHERE saf.id = $1::uuid`, findingID).Scan(
		&out.ID, &out.ProjectID, &out.ExecutionResultID, &tgtID,
		&out.CommitSHA, &out.AnalyzerSource, &out.FindingCategory, &out.Verdict, &sev,
		&out.Title, &out.Rationale, &out.FilePath, &lineStart, &lineEnd,
		&out.CodeSnippetRedacted, &out.Remediation, &out.Status, &out.TriageNote, &fp,
		&out.CreatedAt, &out.UpdatedAt,
		&ownerID, &tgtName, &repoURL,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, "", ErrNotFound
		}
		return Detail{}, "", fmt.Errorf("query source_audit_finding detail: %w", err)
	}
	finalizeFindingNulls(&out.Finding, tgtID, sev, fp, lineStart, lineEnd)
	if tgtName.Valid {
		out.TargetName = &tgtName.String
	}
	if repoURL.Valid {
		out.RepoURL = &repoURL.String
	}

	evRows, err := r.db.QueryContext(ctx, `
SELECT
    id::text, project_id::text, execution_result_id::text, evidence_type,
    file_name, mime_type, size_bytes, sha256_digest,
    related_finding_type, related_finding_id::text, created_at
FROM evidence
WHERE project_id = $1::uuid
  AND related_finding_type = 'source_audit_finding'
  AND related_finding_id = $2::uuid
ORDER BY created_at ASC, id ASC`, out.ProjectID, out.ID)
	if err != nil {
		return Detail{}, "", fmt.Errorf("list evidence for source_audit_finding: %w", err)
	}
	defer func() { _ = evRows.Close() }()

	evItems := make([]evidence.Item, 0)
	for evRows.Next() {
		var it evidence.Item
		var relType, relID sql.NullString
		if err := evRows.Scan(
			&it.ID, &it.ProjectID, &it.ExecutionResultID, &it.EvidenceType,
			&it.FileName, &it.MimeType, &it.SizeBytes, &it.SHA256Digest,
			&relType, &relID, &it.CreatedAt,
		); err != nil {
			return Detail{}, "", fmt.Errorf("scan source_audit_finding evidence: %w", err)
		}
		if relType.Valid {
			it.RelatedFindingType = &relType.String
		}
		if relID.Valid {
			it.RelatedFindingID = &relID.String
		}
		it.CreatedAt = it.CreatedAt.UTC()
		evItems = append(evItems, it)
	}
	if err := evRows.Err(); err != nil {
		return Detail{}, "", err
	}
	out.Evidence = evItems
	return out, ownerID, nil
}

func (r *Repository) LockForUpdateTx(ctx context.Context, tx *sql.Tx, findingID string) (Finding, ProjectOwnerState, error) {
	if tx == nil {
		return Finding{}, ProjectOwnerState{}, ErrNilTx
	}
	var f Finding
	var ps ProjectOwnerState
	var tgtID, sev, fp sql.NullString
	var lineStart, lineEnd sql.NullInt32
	err := tx.QueryRowContext(ctx, `
SELECT
    saf.id::text, saf.project_id::text, saf.execution_result_id::text, saf.target_id::text,
    saf.commit_sha, saf.analyzer_source, saf.finding_category, saf.verdict, saf.severity,
    saf.title, saf.rationale, saf.file_path, saf.line_start, saf.line_end,
    saf.code_snippet_redacted, saf.remediation, saf.status, saf.triage_note, saf.fingerprint,
    saf.created_at, saf.updated_at,
    p.created_by::text, p.status
FROM source_audit_findings saf
JOIN projects p ON p.id = saf.project_id
WHERE saf.id = $1::uuid
FOR UPDATE OF saf, p`, findingID).Scan(
		&f.ID, &f.ProjectID, &f.ExecutionResultID, &tgtID,
		&f.CommitSHA, &f.AnalyzerSource, &f.FindingCategory, &f.Verdict, &sev,
		&f.Title, &f.Rationale, &f.FilePath, &lineStart, &lineEnd,
		&f.CodeSnippetRedacted, &f.Remediation, &f.Status, &f.TriageNote, &fp,
		&f.CreatedAt, &f.UpdatedAt,
		&ps.OwnerID, &ps.Status,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Finding{}, ProjectOwnerState{}, ErrNotFound
		}
		return Finding{}, ProjectOwnerState{}, fmt.Errorf("lock source_audit_finding: %w", err)
	}
	finalizeFindingNulls(&f, tgtID, sev, fp, lineStart, lineEnd)
	return f, ps, nil
}

func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, f Finding) (Finding, error) {
	if tx == nil {
		return Finding{}, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
UPDATE source_audit_findings
SET status = $3,
    triage_note = $4,
    updated_at = NOW()
WHERE id = $1::uuid AND project_id = $2::uuid
RETURNING `+findingReturningColumns,
		f.ID, f.ProjectID, f.Status, f.TriageNote,
	)
	return scanFinding(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanFinding(s rowScanner) (Finding, error) {
	var f Finding
	var tgtID, sev, fp sql.NullString
	var lineStart, lineEnd sql.NullInt32
	err := s.Scan(
		&f.ID, &f.ProjectID, &f.ExecutionResultID, &tgtID,
		&f.CommitSHA, &f.AnalyzerSource, &f.FindingCategory, &f.Verdict, &sev,
		&f.Title, &f.Rationale, &f.FilePath, &lineStart, &lineEnd,
		&f.CodeSnippetRedacted, &f.Remediation, &f.Status, &f.TriageNote, &fp,
		&f.CreatedAt, &f.UpdatedAt,
	)
	if err != nil {
		return Finding{}, err
	}
	finalizeFindingNulls(&f, tgtID, sev, fp, lineStart, lineEnd)
	return f, nil
}

func finalizeFindingNulls(f *Finding, tgtID, sev, fp sql.NullString, lineStart, lineEnd sql.NullInt32) {
	if tgtID.Valid {
		v := tgtID.String
		f.TargetID = &v
	}
	if sev.Valid {
		v := sev.String
		f.Severity = &v
	}
	if fp.Valid {
		v := fp.String
		f.Fingerprint = &v
	}
	if lineStart.Valid {
		v := int(lineStart.Int32)
		f.LineStart = &v
	}
	if lineEnd.Valid {
		v := int(lineEnd.Int32)
		f.LineEnd = &v
	}
	f.CreatedAt = f.CreatedAt.UTC()
	f.UpdatedAt = f.UpdatedAt.UTC()
}
