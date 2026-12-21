package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// InsertInput specifies fields required to insert a verified evidence metadata record inside tx.
type InsertInput struct {
	ID                 string
	ProjectID          string
	ExecutionResultID  string
	EvidenceType       string
	FileName           string
	StoragePath        string
	MimeType           string
	SizeBytes          int64
	SHA256Digest       string
	RelatedFindingType *string
	RelatedFindingID   *string
}

// DownloadRecord pairs a sanitized evidence metadata record with internal ownership/storage metadata.
type DownloadRecord struct {
	Item           Item
	OwnerID        string
	ExecutionJobID string
}

// Repository manages PostgreSQL persistence for the evidence table.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs an evidence Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: database handle must not be nil", ErrValidation)
	}
	return &Repository{db: db}, nil
}

// InsertTx persists a verified evidence metadata row inside caller transaction tx.
func (r *Repository) InsertTx(ctx context.Context, tx *sql.Tx, in InsertInput) (Item, error) {
	if tx == nil {
		return Item{}, fmt.Errorf("%w: transaction handle must not be nil", ErrValidation)
	}
	projID, ok := project.NormalizeUUID(in.ProjectID)
	if !ok {
		return Item{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	resID, ok := project.NormalizeUUID(in.ExecutionResultID)
	if !ok {
		return Item{}, fmt.Errorf("%w: invalid execution_result_id", ErrValidation)
	}
	if !IsValidEvidenceType(in.EvidenceType) {
		return Item{}, fmt.Errorf("%w: invalid evidence_type %q", ErrValidation, in.EvidenceType)
	}
	digest := strings.ToLower(strings.TrimSpace(in.SHA256Digest))
	if !IsValidSHA256Hex(digest) {
		return Item{}, fmt.Errorf("%w: invalid sha256_digest", ErrValidation)
	}
	fileName := SanitizeFileName(in.FileName)
	storagePath := strings.TrimSpace(in.StoragePath)
	expectedPath, pathErr := ExpectedBlobStoragePath(projID, digest)
	if pathErr != nil || storagePath != expectedPath {
		return Item{}, fmt.Errorf("%w: storage_path does not match project_id and sha256_digest", ErrUnsafePath)
	}
	mimeType, err := NormalizeMIMEType(in.MimeType)
	if err != nil {
		return Item{}, err
	}
	if !IsAllowedMIMEForType(in.EvidenceType, mimeType) {
		return Item{}, fmt.Errorf("%w: mime_type %q is not allowed for evidence_type %q", ErrUnsupportedMediaType, mimeType, in.EvidenceType)
	}
	if in.SizeBytes < 0 {
		return Item{}, fmt.Errorf("%w: size_bytes must be >= 0", ErrValidation)
	}

	var idParam sql.NullString
	if strings.TrimSpace(in.ID) != "" {
		normID, valid := project.NormalizeUUID(in.ID)
		if !valid {
			return Item{}, fmt.Errorf("%w: invalid evidence id", ErrValidation)
		}
		idParam = sql.NullString{String: normID, Valid: true}
	}

	var out Item
	err = tx.QueryRowContext(ctx, `
INSERT INTO evidence (
    id, project_id, execution_result_id, evidence_type,
    file_name, storage_path, mime_type, size_bytes, sha256_digest,
    related_finding_type, related_finding_id
)
VALUES (
    COALESCE($1::uuid, gen_random_uuid()),
    $2::uuid, $3::uuid, $4,
    $5, $6, $7, $8, $9,
    $10, $11::uuid
)
RETURNING
    id::text, project_id::text, execution_result_id::text, evidence_type,
    file_name, storage_path, mime_type, size_bytes, sha256_digest,
    related_finding_type, related_finding_id::text, created_at`,
		idParam,
		projID, resID, in.EvidenceType,
		fileName, storagePath, mimeType, in.SizeBytes, digest,
		in.RelatedFindingType, in.RelatedFindingID,
	).Scan(
		&out.ID, &out.ProjectID, &out.ExecutionResultID, &out.EvidenceType,
		&out.FileName, &out.StoragePath, &out.MimeType, &out.SizeBytes, &out.SHA256Digest,
		&out.RelatedFindingType, &out.RelatedFindingID, &out.CreatedAt,
	)
	if err != nil {
		return Item{}, fmt.Errorf("insert evidence metadata: %w", err)
	}
	return out, nil
}

// GetOwnerByEvidenceID returns the owning project's created_by UUID for RequireResourceOwner middleware.
func (r *Repository) GetOwnerByEvidenceID(ctx context.Context, rawEvidenceID string) (string, error) {
	evID, ok := project.NormalizeUUID(rawEvidenceID)
	if !ok {
		return "", ErrValidation
	}
	var ownerID string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM evidence e
JOIN projects p ON p.id = e.project_id
WHERE e.id = $1::uuid`, evID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup evidence owner: %w", err)
	}
	return ownerID, nil
}

// GetDownloadRecord fetches an evidence record plus its owning user and execution job ID.
func (r *Repository) GetDownloadRecord(ctx context.Context, rawEvidenceID string) (DownloadRecord, error) {
	evID, ok := project.NormalizeUUID(rawEvidenceID)
	if !ok {
		return DownloadRecord{}, ErrValidation
	}
	var rec DownloadRecord
	err := r.db.QueryRowContext(ctx, `
SELECT
    e.id::text, e.project_id::text, e.execution_result_id::text, e.evidence_type,
    e.file_name, e.storage_path, e.mime_type, e.size_bytes, e.sha256_digest,
    e.related_finding_type, e.related_finding_id::text, e.created_at,
    p.created_by::text, er.execution_job_id::text
FROM evidence e
JOIN execution_results er ON er.id = e.execution_result_id AND er.project_id = e.project_id
JOIN projects p ON p.id = e.project_id
WHERE e.id = $1::uuid`, evID).Scan(
		&rec.Item.ID, &rec.Item.ProjectID, &rec.Item.ExecutionResultID, &rec.Item.EvidenceType,
		&rec.Item.FileName, &rec.Item.StoragePath, &rec.Item.MimeType, &rec.Item.SizeBytes, &rec.Item.SHA256Digest,
		&rec.Item.RelatedFindingType, &rec.Item.RelatedFindingID, &rec.Item.CreatedAt,
		&rec.OwnerID, &rec.ExecutionJobID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return DownloadRecord{}, ErrNotFound
		}
		return DownloadRecord{}, fmt.Errorf("get evidence download record: %w", err)
	}
	return rec, nil
}

// ListByExecutionForOwner lists all evidence metadata artifacts bound to executionID for ownerID.
func (r *Repository) ListByExecutionForOwner(ctx context.Context, rawOwnerID, rawExecutionID string) ([]Item, error) {
	ownerID, ok := project.NormalizeUUID(rawOwnerID)
	if !ok {
		return nil, ErrValidation
	}
	execID, ok := project.NormalizeUUID(rawExecutionID)
	if !ok {
		return nil, ErrValidation
	}

	var actualOwner string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
WHERE ej.id = $1::uuid`, execID).Scan(&actualOwner)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("check execution ownership for evidence list: %w", err)
	}
	if actualOwner != ownerID {
		return nil, ErrForbidden
	}

	rows, err := r.db.QueryContext(ctx, `
SELECT
    e.id::text, e.project_id::text, e.execution_result_id::text, e.evidence_type,
    e.file_name, e.storage_path, e.mime_type, e.size_bytes, e.sha256_digest,
    e.related_finding_type, e.related_finding_id::text, e.created_at
FROM evidence e
JOIN execution_results er ON er.id = e.execution_result_id AND er.project_id = e.project_id
WHERE er.execution_job_id = $1::uuid
  AND e.project_id = er.project_id
ORDER BY e.created_at ASC, e.id ASC`, execID)
	if err != nil {
		return nil, fmt.Errorf("list evidence for execution: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Item, 0)
	for rows.Next() {
		var it Item
		if err := rows.Scan(
			&it.ID, &it.ProjectID, &it.ExecutionResultID, &it.EvidenceType,
			&it.FileName, &it.StoragePath, &it.MimeType, &it.SizeBytes, &it.SHA256Digest,
			&it.RelatedFindingType, &it.RelatedFindingID, &it.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan evidence row: %w", err)
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate evidence rows: %w", err)
	}
	return items, nil
}

// IsBlobReferenced checks whether any evidence row in PostgreSQL references storagePath.
func (r *Repository) IsBlobReferenced(ctx context.Context, storagePath string) (bool, error) {
	var exists bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM evidence WHERE storage_path = $1)`,
		strings.TrimSpace(storagePath),
	).Scan(&exists); err != nil {
		return true, fmt.Errorf("check evidence blob reference: %w", err)
	}
	return exists, nil
}

// IsExecutionTerminal reports whether executionID has reached a terminal status (or does not exist).
func (r *Repository) IsExecutionTerminal(ctx context.Context, executionID string) (bool, error) {
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return false, ErrValidation
	}
	var status string
	err := r.db.QueryRowContext(ctx,
		`SELECT status FROM execution_jobs WHERE id = $1::uuid`, execID,
	).Scan(&status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		return false, fmt.Errorf("check execution status for orphan gc: %w", err)
	}
	switch status {
	case "Completed", "Failed", "TimedOut", "Cancelled":
		return true, nil
	default:
		return false, nil
	}
}

// BeginTx opens a database transaction on the evidence repository handle.
func (r *Repository) BeginTx(ctx context.Context) (*sql.Tx, error) {
	return r.db.BeginTx(ctx, nil)
}

// LinkFindingTx verifies evidence ownership, active project status, and same-project existence
// of the target finding inside tx, then updates related_finding_type and related_finding_id.
func (r *Repository) LinkFindingTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	rawEvidenceID string,
	findingType string,
	rawFindingID string,
) (Item, error) {
	if tx == nil {
		return Item{}, fmt.Errorf("%w: transaction handle must not be nil", ErrValidation)
	}
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Item{}, ErrValidation
	}
	evID, ok := project.NormalizeUUID(rawEvidenceID)
	if !ok {
		return Item{}, fmt.Errorf("%w: invalid evidence_id", ErrValidation)
	}
	ft := strings.TrimSpace(findingType)
	if !IsValidFindingType(ft) {
		return Item{}, fmt.Errorf("%w: invalid related_finding_type %q", ErrValidation, findingType)
	}
	fID, ok := project.NormalizeUUID(rawFindingID)
	if !ok {
		return Item{}, fmt.Errorf("%w: invalid related_finding_id", ErrValidation)
	}

	var projID, ownerID, projStatus string
	err := tx.QueryRowContext(ctx, `
SELECT e.project_id::text, p.created_by::text, p.status
FROM evidence e
JOIN projects p ON p.id = e.project_id
WHERE e.id = $1::uuid
FOR UPDATE OF e, p`, evID).Scan(&projID, &ownerID, &projStatus)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Item{}, ErrNotFound
		}
		return Item{}, fmt.Errorf("lock evidence for finding link: %w", err)
	}
	if ownerID != normActor {
		return Item{}, ErrForbidden
	}
	if projStatus == project.StatusArchived {
		return Item{}, ErrProjectArchived
	}

	exists, err := findingExistsInProjectTx(ctx, tx, projID, ft, fID)
	if err != nil {
		return Item{}, err
	}
	if !exists {
		return Item{}, ErrNotFound
	}

	var out Item
	var relType, relID sql.NullString
	err = tx.QueryRowContext(ctx, `
UPDATE evidence
SET related_finding_type = $3,
    related_finding_id = $4::uuid
WHERE id = $1::uuid AND project_id = $2::uuid
RETURNING
    id::text, project_id::text, execution_result_id::text, evidence_type,
    file_name, storage_path, mime_type, size_bytes, sha256_digest,
    related_finding_type, related_finding_id::text, created_at`,
		evID, projID, ft, fID,
	).Scan(
		&out.ID, &out.ProjectID, &out.ExecutionResultID, &out.EvidenceType,
		&out.FileName, &out.StoragePath, &out.MimeType, &out.SizeBytes, &out.SHA256Digest,
		&relType, &relID, &out.CreatedAt,
	)
	if err != nil {
		return Item{}, fmt.Errorf("update evidence finding link: %w", err)
	}
	if relType.Valid {
		out.RelatedFindingType = &relType.String
	}
	if relID.Valid {
		out.RelatedFindingID = &relID.String
	}
	out.CreatedAt = out.CreatedAt.UTC()
	return out, nil
}

// ListByFindingForOwner returns evidence items linked to a specific finding after checking project ownership.
func (r *Repository) ListByFindingForOwner(
	ctx context.Context,
	rawOwnerID string,
	findingType string,
	rawFindingID string,
) ([]Item, error) {
	ownerID, ok := project.NormalizeUUID(rawOwnerID)
	if !ok {
		return nil, ErrValidation
	}
	ft := strings.TrimSpace(findingType)
	if !IsValidFindingType(ft) {
		return nil, ErrValidation
	}
	fID, ok := project.NormalizeUUID(rawFindingID)
	if !ok {
		return nil, ErrValidation
	}

	var projID, actualOwner string
	var lookupSQL string
	switch ft {
	case FindingTypeDefect:
		lookupSQL = `SELECT d.project_id::text, p.created_by::text FROM defects d JOIN projects p ON p.id = d.project_id WHERE d.id = $1::uuid`
	case FindingTypeSecurityFinding:
		lookupSQL = `SELECT sf.project_id::text, p.created_by::text FROM security_findings sf JOIN projects p ON p.id = sf.project_id WHERE sf.id = $1::uuid`
	case FindingTypeSourceAuditFinding:
		lookupSQL = `SELECT saf.project_id::text, p.created_by::text FROM source_audit_findings saf JOIN projects p ON p.id = saf.project_id WHERE saf.id = $1::uuid`
	}
	if err := r.db.QueryRowContext(ctx, lookupSQL, fID).Scan(&projID, &actualOwner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("lookup finding owner for evidence list: %w", err)
	}
	if actualOwner != ownerID {
		return nil, ErrForbidden
	}

	rows, err := r.db.QueryContext(ctx, `
SELECT
    id::text, project_id::text, execution_result_id::text, evidence_type,
    file_name, storage_path, mime_type, size_bytes, sha256_digest,
    related_finding_type, related_finding_id::text, created_at
FROM evidence
WHERE project_id = $1::uuid
  AND related_finding_type = $2
  AND related_finding_id = $3::uuid
ORDER BY created_at ASC, id ASC`, projID, ft, fID)
	if err != nil {
		return nil, fmt.Errorf("list evidence for finding: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Item, 0)
	for rows.Next() {
		var it Item
		var relType, relID sql.NullString
		if err := rows.Scan(
			&it.ID, &it.ProjectID, &it.ExecutionResultID, &it.EvidenceType,
			&it.FileName, &it.StoragePath, &it.MimeType, &it.SizeBytes, &it.SHA256Digest,
			&relType, &relID, &it.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan finding evidence row: %w", err)
		}
		if relType.Valid {
			it.RelatedFindingType = &relType.String
		}
		if relID.Valid {
			it.RelatedFindingID = &relID.String
		}
		it.CreatedAt = it.CreatedAt.UTC()
		items = append(items, it)
	}
	return items, rows.Err()
}

func findingExistsInProjectTx(ctx context.Context, tx *sql.Tx, projectID, findingType, findingID string) (bool, error) {
	var q string
	switch findingType {
	case FindingTypeDefect:
		q = `SELECT EXISTS (SELECT 1 FROM defects WHERE id = $1::uuid AND project_id = $2::uuid)`
	case FindingTypeSecurityFinding:
		q = `SELECT EXISTS (SELECT 1 FROM security_findings WHERE id = $1::uuid AND project_id = $2::uuid)`
	case FindingTypeSourceAuditFinding:
		q = `SELECT EXISTS (SELECT 1 FROM source_audit_findings WHERE id = $1::uuid AND project_id = $2::uuid)`
	default:
		return false, ErrValidation
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, q, findingID, projectID).Scan(&exists); err != nil {
		return false, fmt.Errorf("verify finding existence in project: %w", err)
	}
	return exists, nil
}
