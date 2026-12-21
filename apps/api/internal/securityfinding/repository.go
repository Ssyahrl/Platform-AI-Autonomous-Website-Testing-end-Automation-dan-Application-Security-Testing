package securityfinding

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
    tool_source,
    rule_or_template_id,
    title,
    description,
    severity,
    confidence,
    cwe_id,
    owasp_category,
    affected_url,
    http_method,
    affected_parameter,
    evidence_snippet,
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
		return ProjectOwnerState{}, fmt.Errorf("query security_finding project owner: %w", err)
	}
	return st, nil
}

func (r *Repository) GetFindingOwnerID(ctx context.Context, findingID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM security_findings sf
JOIN projects p ON p.id = sf.project_id
WHERE sf.id = $1::uuid`, findingID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup security_finding owner: %w", err)
	}
	return ownerID, nil
}

func (r *Repository) UpsertTx(ctx context.Context, tx *sql.Tx, in CreateInput) (Finding, bool, error) {
	if tx == nil {
		return Finding{}, false, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO security_findings (
    project_id, execution_result_id, tool_source, rule_or_template_id,
    title, description, severity, confidence, cwe_id, owasp_category,
    affected_url, http_method, affected_parameter, evidence_snippet, remediation,
    status, fingerprint
)
VALUES (
    $1::uuid, $2::uuid, $3, $4,
    $5, $6, $7, $8, $9, $10,
    $11, $12, $13, $14, $15,
    'open', $16
)
ON CONFLICT (execution_result_id, fingerprint) WHERE fingerprint IS NOT NULL
DO NOTHING
RETURNING `+findingReturningColumns,
		in.ProjectID, in.ExecutionResultID, in.ToolSource, in.RuleOrTemplateID,
		in.Title, in.Description, in.Severity, in.Confidence, in.CWEID, in.OWASPCategory,
		in.AffectedURL, in.HTTPMethod, in.AffectedParameter, in.EvidenceSnippet, in.Remediation,
		in.Fingerprint,
	)
	f, err := scanFinding(row)
	if err == nil {
		return f, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) || in.Fingerprint == nil {
		return Finding{}, false, fmt.Errorf("upsert security_finding: %w", err)
	}

	existing := tx.QueryRowContext(ctx, `
SELECT `+findingReturningColumns+`
FROM security_findings
WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND fingerprint = $3
LIMIT 1`, in.ProjectID, in.ExecutionResultID, *in.Fingerprint)
	f, err = scanFinding(existing)
	if err != nil {
		return Finding{}, false, fmt.Errorf("load duplicate security_finding: %w", err)
	}
	return f, false, nil
}

func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var erArg any
	if filter.ExecutionResultID != nil {
		erArg = *filter.ExecutionResultID
	}
	var searchPat *string
	if filter.Search != nil {
		p := EscapeLikePattern(*filter.Search)
		searchPat = &p
	}

	const whereClause = `
WHERE sf.project_id = $1::uuid
  AND ($2::text IS NULL OR sf.severity = $2)
  AND ($3::text IS NULL OR sf.tool_source = $3)
  AND ($4::text IS NULL OR sf.status = $4)
  AND ($5::text IS NULL OR sf.confidence = $5)
  AND ($6::uuid IS NULL OR sf.execution_result_id = $6::uuid)
  AND (
      $7::text IS NULL
      OR sf.title ILIKE $7 ESCAPE '\'
      OR sf.rule_or_template_id ILIKE $7 ESCAPE '\'
      OR sf.affected_url ILIKE $7 ESCAPE '\'
  )`

	var total, stOpen, stConf, stMit, stAcc, stFP int
	if err := r.db.QueryRowContext(ctx, `
SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE sf.status = 'open'),
    COUNT(*) FILTER (WHERE sf.status = 'confirmed'),
    COUNT(*) FILTER (WHERE sf.status = 'mitigated'),
    COUNT(*) FILTER (WHERE sf.status = 'accepted_risk'),
    COUNT(*) FILTER (WHERE sf.status = 'false_positive')
FROM security_findings sf `+whereClause,
		projectID, filter.Severity, filter.ToolSource, filter.Status, filter.Confidence, erArg, searchPat,
	).Scan(&total, &stOpen, &stConf, &stMit, &stAcc, &stFP); err != nil {
		return ListResult{}, fmt.Errorf("count security_findings: %w", err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	rows, err := r.db.QueryContext(ctx, `
SELECT `+findingReturningColumns+`
FROM security_findings sf `+whereClause+`
ORDER BY sf.created_at DESC, sf.id DESC
LIMIT $8 OFFSET $9`,
		projectID, filter.Severity, filter.ToolSource, filter.Status, filter.Confidence, erArg, searchPat, filter.Limit, offset,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("list security_findings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Finding, 0)
	for rows.Next() {
		f, scanErr := scanFinding(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan security_finding: %w", scanErr)
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate security_findings: %w", err)
	}

	return ListResult{
		Items: items,
		Summary: map[string]int{
			StatusOpen:          stOpen,
			StatusConfirmed:     stConf,
			StatusMitigated:     stMit,
			StatusAcceptedRisk:  stAcc,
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
	var erArg any
	if filter.ExecutionResultID != nil {
		erArg = *filter.ExecutionResultID
	}
	var searchPat *string
	if filter.Search != nil {
		p := EscapeLikePattern(*filter.Search)
		searchPat = &p
	}

	rows, err := r.db.QueryContext(ctx, `
SELECT `+findingReturningColumns+`
FROM security_findings sf
WHERE sf.project_id = $1::uuid
  AND ($2::text IS NULL OR sf.severity = $2)
  AND ($3::text IS NULL OR sf.tool_source = $3)
  AND ($4::text IS NULL OR sf.status = $4)
  AND ($5::text IS NULL OR sf.confidence = $5)
  AND ($6::uuid IS NULL OR sf.execution_result_id = $6::uuid)
  AND (
      $7::text IS NULL
      OR sf.title ILIKE $7 ESCAPE '\'
      OR sf.rule_or_template_id ILIKE $7 ESCAPE '\'
      OR sf.affected_url ILIKE $7 ESCAPE '\'
  )
ORDER BY sf.created_at DESC, sf.id DESC
LIMIT $8`,
		projectID, filter.Severity, filter.ToolSource, filter.Status, filter.Confidence, erArg, searchPat, maxRows+1,
	)
	if err != nil {
		return nil, false, fmt.Errorf("list security_findings for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Finding, 0)
	for rows.Next() {
		f, scanErr := scanFinding(rows)
		if scanErr != nil {
			return nil, false, fmt.Errorf("scan export security_finding: %w", scanErr)
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate export security_findings: %w", err)
	}
	if len(items) > maxRows {
		return items[:maxRows], true, nil
	}
	return items, false, nil
}

func (r *Repository) GetDetailWithOwner(ctx context.Context, findingID string) (Detail, string, error) {
	var out Detail
	var ownerID string
	var cwe, owasp, method, param, fp sql.NullString
	err := r.db.QueryRowContext(ctx, `
SELECT
    sf.id::text, sf.project_id::text, sf.execution_result_id::text, sf.tool_source,
    sf.rule_or_template_id, sf.title, sf.description, sf.severity, sf.confidence,
    sf.cwe_id, sf.owasp_category, sf.affected_url, sf.http_method, sf.affected_parameter,
    sf.evidence_snippet, sf.remediation, sf.status, sf.triage_note, sf.fingerprint,
    sf.created_at, sf.updated_at,
    p.created_by::text
FROM security_findings sf
JOIN projects p ON p.id = sf.project_id
WHERE sf.id = $1::uuid`, findingID).Scan(
		&out.ID, &out.ProjectID, &out.ExecutionResultID, &out.ToolSource,
		&out.RuleOrTemplateID, &out.Title, &out.Description, &out.Severity, &out.Confidence,
		&cwe, &owasp, &out.AffectedURL, &method, &param,
		&out.EvidenceSnippet, &out.Remediation, &out.Status, &out.TriageNote, &fp,
		&out.CreatedAt, &out.UpdatedAt, &ownerID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, "", ErrNotFound
		}
		return Detail{}, "", fmt.Errorf("query security_finding detail: %w", err)
	}
	finalizeFindingNulls(&out.Finding, cwe, owasp, method, param, fp)

	evRows, err := r.db.QueryContext(ctx, `
SELECT
    id::text, project_id::text, execution_result_id::text, evidence_type,
    file_name, mime_type, size_bytes, sha256_digest,
    related_finding_type, related_finding_id::text, created_at
FROM evidence
WHERE project_id = $1::uuid
  AND related_finding_type = 'security_finding'
  AND related_finding_id = $2::uuid
ORDER BY created_at ASC, id ASC`, out.ProjectID, out.ID)
	if err != nil {
		return Detail{}, "", fmt.Errorf("list evidence for security_finding: %w", err)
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
			return Detail{}, "", fmt.Errorf("scan security_finding evidence: %w", err)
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
	var cwe, owasp, method, param, fp sql.NullString
	err := tx.QueryRowContext(ctx, `
SELECT
    sf.id::text, sf.project_id::text, sf.execution_result_id::text, sf.tool_source,
    sf.rule_or_template_id, sf.title, sf.description, sf.severity, sf.confidence,
    sf.cwe_id, sf.owasp_category, sf.affected_url, sf.http_method, sf.affected_parameter,
    sf.evidence_snippet, sf.remediation, sf.status, sf.triage_note, sf.fingerprint,
    sf.created_at, sf.updated_at,
    p.created_by::text, p.status
FROM security_findings sf
JOIN projects p ON p.id = sf.project_id
WHERE sf.id = $1::uuid
FOR UPDATE OF sf, p`, findingID).Scan(
		&f.ID, &f.ProjectID, &f.ExecutionResultID, &f.ToolSource,
		&f.RuleOrTemplateID, &f.Title, &f.Description, &f.Severity, &f.Confidence,
		&cwe, &owasp, &f.AffectedURL, &method, &param,
		&f.EvidenceSnippet, &f.Remediation, &f.Status, &f.TriageNote, &fp,
		&f.CreatedAt, &f.UpdatedAt,
		&ps.OwnerID, &ps.Status,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Finding{}, ProjectOwnerState{}, ErrNotFound
		}
		return Finding{}, ProjectOwnerState{}, fmt.Errorf("lock security_finding: %w", err)
	}
	finalizeFindingNulls(&f, cwe, owasp, method, param, fp)
	return f, ps, nil
}

func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, f Finding) (Finding, error) {
	if tx == nil {
		return Finding{}, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
UPDATE security_findings
SET status = $3,
    confidence = $4,
    triage_note = $5,
    updated_at = NOW()
WHERE id = $1::uuid AND project_id = $2::uuid
RETURNING `+findingReturningColumns,
		f.ID, f.ProjectID, f.Status, f.Confidence, f.TriageNote,
	)
	return scanFinding(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanFinding(s rowScanner) (Finding, error) {
	var f Finding
	var cwe, owasp, method, param, fp sql.NullString
	err := s.Scan(
		&f.ID, &f.ProjectID, &f.ExecutionResultID, &f.ToolSource,
		&f.RuleOrTemplateID, &f.Title, &f.Description, &f.Severity, &f.Confidence,
		&cwe, &owasp, &f.AffectedURL, &method, &param,
		&f.EvidenceSnippet, &f.Remediation, &f.Status, &f.TriageNote, &fp,
		&f.CreatedAt, &f.UpdatedAt,
	)
	if err != nil {
		return Finding{}, err
	}
	finalizeFindingNulls(&f, cwe, owasp, method, param, fp)
	return f, nil
}

func finalizeFindingNulls(f *Finding, cwe, owasp, method, param, fp sql.NullString) {
	if cwe.Valid {
		v := cwe.String
		f.CWEID = &v
	}
	if owasp.Valid {
		v := owasp.String
		f.OWASPCategory = &v
	}
	if method.Valid {
		v := method.String
		f.HTTPMethod = &v
	}
	if param.Valid {
		v := param.String
		f.AffectedParameter = &v
	}
	if fp.Valid {
		v := fp.String
		f.Fingerprint = &v
	}
	f.CreatedAt = f.CreatedAt.UTC()
	f.UpdatedAt = f.UpdatedAt.UTC()
}
