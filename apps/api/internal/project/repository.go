package project

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

const projectReturningColumns = `
    id::text,
    created_by::text,
    name,
    description,
    status,
    archived_at,
    created_at,
    updated_at`

// Repository manages PostgreSQL persistence for the projects table.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed project Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// CreateTx inserts a new project row inside tx and returns the persisted Project.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, ownerID string, in CreateInput) (Project, error) {
	if tx == nil {
		return Project{}, ErrNilTx
	}

	const insertSQL = `
INSERT INTO projects (
    created_by,
    name,
    description,
    status
)
VALUES ($1::uuid, $2, $3, 'active')
RETURNING` + projectReturningColumns

	proj, err := scanProject(tx.QueryRowContext(ctx, insertSQL, ownerID, in.Name, in.Description))
	if err != nil {
		if isUniqueViolation(err) {
			return Project{}, ErrDuplicateName
		}
		return Project{}, fmt.Errorf("insert project: %w", err)
	}
	return proj, nil
}

// GetOwnerID looks up only the owning user UUID for a project.
// It returns ErrNotFound if no matching row exists.
func (r *Repository) GetOwnerID(ctx context.Context, projectID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx, `SELECT created_by::text FROM projects WHERE id = $1::uuid`, projectID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup project owner: %w", err)
	}
	return ownerID, nil
}

// GetDetailByID returns a project along with live aggregate summary counts.
func (r *Repository) GetDetailByID(ctx context.Context, projectID string) (Detail, error) {
	const querySQL = `
SELECT
    p.id::text,
    p.created_by::text,
    p.name,
    p.description,
    p.status,
    p.archived_at,
    p.created_at,
    p.updated_at,
    (SELECT COUNT(*) FROM project_targets pt WHERE pt.project_id = p.id) AS targets_count,
    (SELECT COUNT(*) FROM test_plans tp WHERE tp.project_id = p.id) AS test_plans_count,
    (SELECT COUNT(*) FROM defects d WHERE d.project_id = p.id AND d.status IN ('open', 'triaged')) AS open_defects_count,
    (SELECT COUNT(*) FROM security_findings sf WHERE sf.project_id = p.id AND sf.status IN ('open', 'confirmed')) AS open_vulnerabilities_count
FROM projects p
WHERE p.id = $1::uuid`

	var detail Detail
	var archivedAt sql.NullTime
	err := r.db.QueryRowContext(ctx, querySQL, projectID).Scan(
		&detail.ID,
		&detail.CreatedBy,
		&detail.Name,
		&detail.Description,
		&detail.Status,
		&archivedAt,
		&detail.CreatedAt,
		&detail.UpdatedAt,
		&detail.TargetsCount,
		&detail.TestPlansCount,
		&detail.OpenDefectsCount,
		&detail.OpenVulnerabilitiesCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, ErrNotFound
		}
		return Detail{}, fmt.Errorf("query project detail: %w", err)
	}
	if archivedAt.Valid {
		t := archivedAt.Time.UTC()
		detail.ArchivedAt = &t
	}
	detail.CreatedAt = detail.CreatedAt.UTC()
	detail.UpdatedAt = detail.UpdatedAt.UTC()
	return detail, nil
}

// ListByOwner returns a paginated list of projects owned by ownerID.
func (r *Repository) ListByOwner(ctx context.Context, ownerID string, filter ListFilter) (ListResult, error) {
	const countSQL = `
SELECT COUNT(*)
FROM projects
WHERE created_by = $1::uuid
  AND ($2::text IS NULL OR status = $2)`

	var totalItems int
	if err := r.db.QueryRowContext(ctx, countSQL, ownerID, filter.Status).Scan(&totalItems); err != nil {
		return ListResult{}, fmt.Errorf("count projects: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT` + projectReturningColumns + `
FROM projects
WHERE created_by = $1::uuid
  AND ($2::text IS NULL OR status = $2)
ORDER BY created_at DESC, id DESC
LIMIT $3 OFFSET $4`

	rows, err := r.db.QueryContext(ctx, selectSQL, ownerID, filter.Status, filter.Limit, offset)
	if err != nil {
		return ListResult{}, fmt.Errorf("list projects: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Project, 0)
	for rows.Next() {
		p, scanErr := scanProject(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan project row: %w", scanErr)
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate project rows: %w", err)
	}

	return ListResult{
		Items: items,
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: totalItems,
			TotalPages: totalPages,
		},
	}, nil
}

// GetForUpdateTx acquires a row-level FOR UPDATE lock on the project inside tx.
func (r *Repository) GetForUpdateTx(ctx context.Context, tx *sql.Tx, projectID string) (Project, error) {
	if tx == nil {
		return Project{}, ErrNilTx
	}

	const querySQL = `
SELECT` + projectReturningColumns + `
FROM projects
WHERE id = $1::uuid
FOR UPDATE`

	proj, err := scanProject(tx.QueryRowContext(ctx, querySQL, projectID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Project{}, ErrNotFound
		}
		return Project{}, fmt.Errorf("lock project: %w", err)
	}
	return proj, nil
}

// UpdateTx applies name/description changes to an active project inside tx.
func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, projectID, name, description string) (Project, error) {
	if tx == nil {
		return Project{}, ErrNilTx
	}

	const updateSQL = `
UPDATE projects
SET name = $2,
    description = $3,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + projectReturningColumns

	proj, err := scanProject(tx.QueryRowContext(ctx, updateSQL, projectID, name, description))
	if err != nil {
		if isUniqueViolation(err) {
			return Project{}, ErrDuplicateName
		}
		if errors.Is(err, sql.ErrNoRows) {
			return Project{}, ErrNotFound
		}
		return Project{}, fmt.Errorf("update project: %w", err)
	}
	return proj, nil
}

// ArchiveTx transitions an active project to archived status with archived_at = NOW().
func (r *Repository) ArchiveTx(ctx context.Context, tx *sql.Tx, projectID string) (Project, error) {
	if tx == nil {
		return Project{}, ErrNilTx
	}

	const archiveSQL = `
UPDATE projects
SET status = 'archived',
    archived_at = COALESCE(archived_at, NOW()),
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + projectReturningColumns

	proj, err := scanProject(tx.QueryRowContext(ctx, archiveSQL, projectID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Project{}, ErrNotFound
		}
		return Project{}, fmt.Errorf("archive project: %w", err)
	}
	return proj, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanProject(s scanner) (Project, error) {
	var p Project
	var archivedAt sql.NullTime
	err := s.Scan(
		&p.ID,
		&p.CreatedBy,
		&p.Name,
		&p.Description,
		&p.Status,
		&archivedAt,
		&p.CreatedAt,
		&p.UpdatedAt,
	)
	if err != nil {
		return Project{}, err
	}
	if archivedAt.Valid {
		t := archivedAt.Time.UTC()
		p.ArchivedAt = &t
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
