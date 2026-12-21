package feature

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

const featureSelectColumns = `
    f.id::text,
    f.project_id::text,
    f.exploration_id::text,
    f.source_observation_id::text,
    f.name,
    f.description,
    (SELECT COUNT(*) FROM test_cases tc WHERE tc.feature_id = f.id AND tc.project_id = f.project_id) AS test_cases_count,
    f.created_at,
    f.updated_at`

// Repository manages PostgreSQL persistence for the features table and related queries.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed feature Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetProjectOwnerState returns the owning user UUID and lifecycle status of projectID.
func (r *Repository) GetProjectOwnerState(ctx context.Context, projectID string) (ProjectOwnerState, error) {
	var state ProjectOwnerState
	err := r.db.QueryRowContext(ctx, `SELECT created_by::text, status FROM projects WHERE id = $1::uuid`, projectID).
		Scan(&state.OwnerID, &state.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lookup parent project: %w", err)
	}
	return state, nil
}

// LockProjectTx locks the parent project row FOR UPDATE inside tx and returns owner/status.
func (r *Repository) LockProjectTx(ctx context.Context, tx *sql.Tx, projectID string) (ProjectOwnerState, error) {
	if tx == nil {
		return ProjectOwnerState{}, ErrNilTx
	}
	var state ProjectOwnerState
	err := tx.QueryRowContext(ctx, `SELECT created_by::text, status FROM projects WHERE id = $1::uuid FOR UPDATE`, projectID).
		Scan(&state.OwnerID, &state.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lock parent project: %w", err)
	}
	return state, nil
}

// GetFeatureOwnerID returns the owning user UUID via features -> projects for RequireResourceOwner.
func (r *Repository) GetFeatureOwnerID(ctx context.Context, featureID string) (string, error) {
	const querySQL = `
SELECT p.created_by::text
FROM features f
JOIN projects p ON p.id = f.project_id
WHERE f.id = $1::uuid`

	var ownerID string
	err := r.db.QueryRowContext(ctx, querySQL, featureID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup feature owner: %w", err)
	}
	return ownerID, nil
}

// ExplorationExistsInProjectTx reports whether explorationID belongs to projectID.
func (r *Repository) ExplorationExistsInProjectTx(ctx context.Context, tx *sql.Tx, projectID, explorationID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM explorations WHERE id = $1::uuid AND project_id = $2::uuid
)`, explorationID, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("verify exploration provenance: %w", err)
	}
	return exists, nil
}

// GetObservationExplorationTx returns (exists, explorationID) for source_observation_id inside projectID.
func (r *Repository) GetObservationExplorationTx(ctx context.Context, tx *sql.Tx, projectID, observationID string) (bool, string, error) {
	if tx == nil {
		return false, "", ErrNilTx
	}
	var expID string
	err := tx.QueryRowContext(ctx, `
SELECT exploration_id::text
FROM exploration_observations
WHERE id = $1::uuid AND project_id = $2::uuid`, observationID, projectID).Scan(&expID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("verify observation provenance: %w", err)
	}
	return true, expID, nil
}

// CreateTx inserts a new feature row inside tx and returns the persisted Feature.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, projectID string, in CreateInput) (Feature, error) {
	if tx == nil {
		return Feature{}, ErrNilTx
	}

	const insertSQL = `
INSERT INTO features (
    project_id,
    exploration_id,
    source_observation_id,
    name,
    description
)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5)
RETURNING
    id::text,
    project_id::text,
    exploration_id::text,
    source_observation_id::text,
    name,
    description,
    0 AS test_cases_count,
    created_at,
    updated_at`

	var expArg any
	if in.ExplorationID != nil {
		expArg = *in.ExplorationID
	}
	var obsArg any
	if in.SourceObservationID != nil {
		obsArg = *in.SourceObservationID
	}

	feat, err := scanFeature(tx.QueryRowContext(ctx, insertSQL, projectID, expArg, obsArg, in.Name, in.Description))
	if err != nil {
		if isUniqueViolation(err) {
			return Feature{}, ErrDuplicateName
		}
		return Feature{}, fmt.Errorf("insert feature: %w", err)
	}
	return feat, nil
}

// ListByProject returns paginated features strictly belonging to projectID.
func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var searchPattern *string
	if filter.Search != nil {
		pat := EscapeLikePattern(*filter.Search)
		searchPattern = &pat
	}

	var expArg any
	if filter.ExplorationID != nil {
		expArg = *filter.ExplorationID
	}

	const countSQL = `
SELECT COUNT(*)
FROM features f
WHERE f.project_id = $1::uuid
  AND ($2::text IS NULL OR f.name ILIKE $2 ESCAPE '\' OR f.description ILIKE $2 ESCAPE '\')
  AND ($3::uuid IS NULL OR f.exploration_id = $3::uuid)`

	var totalItems int
	if err := r.db.QueryRowContext(ctx, countSQL, projectID, searchPattern, expArg).Scan(&totalItems); err != nil {
		return ListResult{}, fmt.Errorf("count features: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT` + featureSelectColumns + `
FROM features f
WHERE f.project_id = $1::uuid
  AND ($2::text IS NULL OR f.name ILIKE $2 ESCAPE '\' OR f.description ILIKE $2 ESCAPE '\')
  AND ($3::uuid IS NULL OR f.exploration_id = $3::uuid)
ORDER BY f.created_at DESC, f.id DESC
LIMIT $4 OFFSET $5`

	rows, err := r.db.QueryContext(ctx, selectSQL, projectID, searchPattern, expArg, filter.Limit, offset)
	if err != nil {
		return ListResult{}, fmt.Errorf("list features: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Feature, 0)
	for rows.Next() {
		feat, scanErr := scanFeature(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan feature row: %w", scanErr)
		}
		items = append(items, feat)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate feature rows: %w", err)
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

// GetDetailWithOwner returns Feature Detail along with the parent project's owner ID.
func (r *Repository) GetDetailWithOwner(ctx context.Context, featureID string) (Detail, string, error) {
	const detailSQL = `
SELECT` + featureSelectColumns + `,
    p.created_by::text
FROM features f
JOIN projects p ON p.id = f.project_id
WHERE f.id = $1::uuid`

	var feat Feature
	var expID, obsID sql.NullString
	var ownerID string
	err := r.db.QueryRowContext(ctx, detailSQL, featureID).Scan(
		&feat.ID,
		&feat.ProjectID,
		&expID,
		&obsID,
		&feat.Name,
		&feat.Description,
		&feat.TestCasesCount,
		&feat.CreatedAt,
		&feat.UpdatedAt,
		&ownerID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, "", ErrNotFound
		}
		return Detail{}, "", fmt.Errorf("query feature detail: %w", err)
	}
	if expID.Valid {
		s := expID.String
		feat.ExplorationID = &s
	}
	if obsID.Valid {
		s := obsID.String
		feat.SourceObservationID = &s
	}
	feat.CreatedAt = feat.CreatedAt.UTC()
	feat.UpdatedAt = feat.UpdatedAt.UTC()

	const testCasesSQL = `
SELECT
    tc.id::text,
    tc.target_id::text,
    tc.test_plan_id::text,
    tc.test_case_code,
    tc.classification,
    tc.title,
    tc.source_type,
    tc.review_status,
    tc.priority,
    tc.is_enabled,
    tc.order_index,
    COALESCE(le.status, 'NOT EXECUTED'),
    tc.created_at,
    tc.updated_at
FROM test_cases tc
LEFT JOIN LATERAL (
    SELECT tce.status
    FROM test_case_executions tce
    WHERE tce.project_id = tc.project_id
      AND tce.test_case_id = tc.id
    ORDER BY COALESCE(tce.finished_at, tce.started_at, tce.created_at) DESC, tce.created_at DESC, tce.id DESC
    LIMIT 1
) le ON TRUE
WHERE tc.feature_id = $1::uuid
  AND tc.project_id = $2::uuid
ORDER BY tc.order_index ASC, tc.created_at ASC, tc.id ASC`

	rows, err := r.db.QueryContext(ctx, testCasesSQL, feat.ID, feat.ProjectID)
	if err != nil {
		return Detail{}, "", fmt.Errorf("query feature test cases: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	cases := make([]TestCaseSummary, 0)
	for rows.Next() {
		var tc TestCaseSummary
		var planID sql.NullString
		if scanErr := rows.Scan(
			&tc.ID,
			&tc.TargetID,
			&planID,
			&tc.TestCaseCode,
			&tc.Classification,
			&tc.Title,
			&tc.SourceType,
			&tc.ReviewStatus,
			&tc.Priority,
			&tc.IsEnabled,
			&tc.OrderIndex,
			&tc.LatestExecutionStatus,
			&tc.CreatedAt,
			&tc.UpdatedAt,
		); scanErr != nil {
			return Detail{}, "", fmt.Errorf("scan feature test case: %w", scanErr)
		}
		if planID.Valid {
			s := planID.String
			tc.TestPlanID = &s
		}
		tc.CreatedAt = tc.CreatedAt.UTC()
		tc.UpdatedAt = tc.UpdatedAt.UTC()
		cases = append(cases, tc)
	}
	if err := rows.Err(); err != nil {
		return Detail{}, "", fmt.Errorf("iterate feature test cases: %w", err)
	}

	return Detail{
		Feature:   feat,
		TestCases: cases,
	}, ownerID, nil
}

// GetForUpdateTx acquires a row-level FOR UPDATE lock on featureID inside tx.
func (r *Repository) GetForUpdateTx(ctx context.Context, tx *sql.Tx, featureID string) (Feature, error) {
	if tx == nil {
		return Feature{}, ErrNilTx
	}

	const querySQL = `
SELECT` + featureSelectColumns + `
FROM features f
WHERE f.id = $1::uuid
FOR UPDATE OF f`

	feat, err := scanFeature(tx.QueryRowContext(ctx, querySQL, featureID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Feature{}, ErrNotFound
		}
		return Feature{}, fmt.Errorf("lock feature: %w", err)
	}
	return feat, nil
}

// UpdateTx updates mutable fields (name, description) scoped to (featureID, projectID).
func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, projectID, featureID, name, description string) (Feature, error) {
	if tx == nil {
		return Feature{}, ErrNilTx
	}

	const updateSQL = `
UPDATE features f
SET name = $3,
    description = $4,
    updated_at = NOW()
WHERE f.id = $1::uuid
  AND f.project_id = $2::uuid
RETURNING` + featureSelectColumns

	feat, err := scanFeature(tx.QueryRowContext(ctx, updateSQL, featureID, projectID, name, description))
	if err != nil {
		if isUniqueViolation(err) {
			return Feature{}, ErrDuplicateName
		}
		if errors.Is(err, sql.ErrNoRows) {
			return Feature{}, ErrNotFound
		}
		return Feature{}, fmt.Errorf("update feature: %w", err)
	}
	return feat, nil
}

// CountLinkedTestCasesTx returns the number of test_cases currently assigned to featureID within projectID.
func (r *Repository) CountLinkedTestCasesTx(ctx context.Context, tx *sql.Tx, projectID, featureID string) (int, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	var count int
	err := tx.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM test_cases
WHERE feature_id = $1::uuid AND project_id = $2::uuid`, featureID, projectID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count linked test cases: %w", err)
	}
	return count, nil
}

// DeleteTx permanently deletes an unreferenced feature scoped to (featureID, projectID).
func (r *Repository) DeleteTx(ctx context.Context, tx *sql.Tx, projectID, featureID string) error {
	if tx == nil {
		return ErrNilTx
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM features WHERE id = $1::uuid AND project_id = $2::uuid`, featureID, projectID)
	if err != nil {
		return fmt.Errorf("delete feature: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete feature rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanFeature(scanner rowScanner) (Feature, error) {
	var feat Feature
	var expID, obsID sql.NullString
	err := scanner.Scan(
		&feat.ID,
		&feat.ProjectID,
		&expID,
		&obsID,
		&feat.Name,
		&feat.Description,
		&feat.TestCasesCount,
		&feat.CreatedAt,
		&feat.UpdatedAt,
	)
	if err != nil {
		return Feature{}, err
	}
	if expID.Valid {
		s := expID.String
		feat.ExplorationID = &s
	}
	if obsID.Valid {
		s := obsID.String
		feat.SourceObservationID = &s
	}
	feat.CreatedAt = feat.CreatedAt.UTC()
	feat.UpdatedAt = feat.UpdatedAt.UTC()
	return feat, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
