package target

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

const targetReturningColumns = `
    id::text,
    project_id::text,
    target_type,
    name,
    web_url,
    repo_url,
    default_branch,
    authorization_status,
    authorization_note,
    auth_config_encrypted,
    auth_config_nonce,
    is_private_lab,
    private_lab_endpoints,
    validation_status,
    last_validated_at,
    created_at,
    updated_at`

// Repository manages PostgreSQL persistence for project_targets and initial target_scopes.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed target Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// ProjectOwnerState captures parent project ownership and lifecycle status.
type ProjectOwnerState struct {
	OwnerID string
	Status  string
}

// GetProjectOwnerState returns the owning user UUID and status for projectID.
func (r *Repository) GetProjectOwnerState(ctx context.Context, projectID string) (ProjectOwnerState, error) {
	var state ProjectOwnerState
	err := r.db.QueryRowContext(ctx, `SELECT created_by::text, status FROM projects WHERE id = $1::uuid`, projectID).
		Scan(&state.OwnerID, &state.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lookup project state: %w", err)
	}
	return state, nil
}

// LockProjectTx locks the parent project row FOR UPDATE inside tx and returns its owner/status.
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

// GetTargetOwnerID looks up the owning project's created_by UUID for a target.
func (r *Repository) GetTargetOwnerID(ctx context.Context, targetID string) (string, error) {
	const querySQL = `
SELECT p.created_by::text
FROM project_targets pt
JOIN projects p ON p.id = pt.project_id
WHERE pt.id = $1::uuid`

	var ownerID string
	err := r.db.QueryRowContext(ctx, querySQL, targetID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup target owner: %w", err)
	}
	return ownerID, nil
}

// ExistsDuplicateInProjectTx checks whether another target in projectID already uses the same name or URL.
func (r *Repository) ExistsDuplicateInProjectTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	excludeTargetID string,
	name string,
	targetType string,
	canonicalURL string,
) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}

	const checkSQL = `
SELECT EXISTS (
    SELECT 1
    FROM project_targets
    WHERE project_id = $1::uuid
      AND ($2::text = '' OR id <> $2::uuid)
      AND (
          LOWER(BTRIM(name)) = LOWER(BTRIM($3))
          OR ($4 = 'web_url' AND web_url = $5)
          OR ($4 = 'github_repo' AND repo_url = $5)
      )
)`

	var exists bool
	if err := tx.QueryRowContext(ctx, checkSQL, projectID, excludeTargetID, name, targetType, canonicalURL).Scan(&exists); err != nil {
		return false, fmt.Errorf("check duplicate target: %w", err)
	}
	return exists, nil
}

// CreateParams holds fully validated and encrypted row parameters for CreateTx.
type CreateParams struct {
	ID                  string
	ProjectID           string
	TargetType          string
	Name                string
	WebURL              *string
	RepoURL             *string
	DefaultBranch       *string
	AuthorizationStatus string
	AuthorizationNote   string
	AuthConfigEncrypted []byte
	AuthConfigNonce     []byte
	IsPrivateLab        bool
	PrivateLabEndpoints []ssrf.LabEndpoint
	ValidationStatus    string
}

// CreateTx inserts a new project_targets row and returns the persisted Target.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, p CreateParams) (Target, error) {
	if tx == nil {
		return Target{}, ErrNilTx
	}

	endpointsJSON, err := marshalEndpointsJSON(p.PrivateLabEndpoints)
	if err != nil {
		return Target{}, err
	}

	const insertSQL = `
INSERT INTO project_targets (
    id,
    project_id,
    target_type,
    name,
    web_url,
    repo_url,
    default_branch,
    authorization_status,
    authorization_note,
    auth_config_encrypted,
    auth_config_nonce,
    is_private_lab,
    private_lab_endpoints,
    validation_status
)
VALUES (
    $1::uuid,
    $2::uuid,
    $3,
    $4,
    $5,
    $6,
    $7,
    $8,
    $9,
    $10,
    $11,
    $12,
    $13::jsonb,
    $14
)
RETURNING` + targetReturningColumns

	row := tx.QueryRowContext(
		ctx,
		insertSQL,
		p.ID,
		p.ProjectID,
		p.TargetType,
		p.Name,
		p.WebURL,
		p.RepoURL,
		p.DefaultBranch,
		p.AuthorizationStatus,
		p.AuthorizationNote,
		nilIfEmpty(p.AuthConfigEncrypted),
		nilIfEmpty(p.AuthConfigNonce),
		p.IsPrivateLab,
		endpointsJSON,
		p.ValidationStatus,
	)
	t, err := scanTarget(row)
	if err != nil {
		return Target{}, fmt.Errorf("insert project_target: %w", err)
	}
	return t, nil
}

// CreateDefaultScopeTx inserts the initial 1:1 target_scopes record for targetID inside tx.
func (r *Repository) CreateDefaultScopeTx(ctx context.Context, tx *sql.Tx, targetID, updatedBy string, allowedHosts, allowedMethods []string) error {
	if tx == nil {
		return ErrNilTx
	}
	if allowedHosts == nil {
		allowedHosts = []string{}
	}
	if len(allowedMethods) == 0 {
		allowedMethods = []string{"GET", "POST"}
	}
	hostsJSON, err := json.Marshal(allowedHosts)
	if err != nil {
		return fmt.Errorf("marshal default allowed_hosts: %w", err)
	}
	methodsJSON, err := json.Marshal(allowedMethods)
	if err != nil {
		return fmt.Errorf("marshal default allowed_methods: %w", err)
	}

	const insertScopeSQL = `
INSERT INTO target_scopes (
    target_id,
    allowed_hosts,
    allowed_methods,
    updated_by
)
VALUES ($1::uuid, $2::jsonb, $3::jsonb, $4::uuid)`

	if _, err := tx.ExecContext(ctx, insertScopeSQL, targetID, string(hostsJSON), string(methodsJSON), updatedBy); err != nil {
		return fmt.Errorf("insert default target_scope: %w", err)
	}
	return nil
}

// ListByProject returns all targets belonging to projectID ordered newest-first.
func (r *Repository) ListByProject(ctx context.Context, projectID string) ([]Target, error) {
	const selectSQL = `
SELECT` + targetReturningColumns + `
FROM project_targets
WHERE project_id = $1::uuid
ORDER BY created_at DESC, id DESC`

	rows, err := r.db.QueryContext(ctx, selectSQL, projectID)
	if err != nil {
		return nil, fmt.Errorf("list project targets: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Target, 0)
	for rows.Next() {
		t, scanErr := scanTarget(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan project target: %w", scanErr)
		}
		items = append(items, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate project targets: %w", err)
	}
	return items, nil
}

// WithProjectState holds a target row alongside its owning project owner & status.
type WithProjectState struct {
	Target        Target
	ProjectOwner  string
	ProjectStatus string
}

// GetWithOwner reads a target row and its parent project owner/status without acquiring locks.
func (r *Repository) GetWithOwner(ctx context.Context, targetID string) (WithProjectState, error) {
	return r.queryWithOwner(ctx, r.db, targetID, false)
}

// GetWithOwnerForUpdateTx locks the target row and its parent project FOR UPDATE inside tx.
func (r *Repository) GetWithOwnerForUpdateTx(ctx context.Context, tx *sql.Tx, targetID string) (WithProjectState, error) {
	if tx == nil {
		return WithProjectState{}, ErrNilTx
	}
	return r.queryWithOwner(ctx, tx, targetID, true)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (r *Repository) queryWithOwner(ctx context.Context, q rowQuerier, targetID string, forUpdate bool) (WithProjectState, error) {
	querySQL := `
SELECT
    pt.id::text,
    pt.project_id::text,
    pt.target_type,
    pt.name,
    pt.web_url,
    pt.repo_url,
    pt.default_branch,
    pt.authorization_status,
    pt.authorization_note,
    pt.auth_config_encrypted,
    pt.auth_config_nonce,
    pt.is_private_lab,
    pt.private_lab_endpoints,
    pt.validation_status,
    pt.last_validated_at,
    pt.created_at,
    pt.updated_at,
    p.created_by::text,
    p.status
FROM project_targets pt
JOIN projects p ON p.id = pt.project_id
WHERE pt.id = $1::uuid`
	if forUpdate {
		querySQL += "\nFOR UPDATE OF pt, p"
	}

	var res WithProjectState
	var webURL, repoURL, defaultBranch sql.NullString
	var lastValidatedAt sql.NullTime
	var endpointsRaw []byte

	err := q.QueryRowContext(ctx, querySQL, targetID).Scan(
		&res.Target.ID,
		&res.Target.ProjectID,
		&res.Target.TargetType,
		&res.Target.Name,
		&webURL,
		&repoURL,
		&defaultBranch,
		&res.Target.AuthorizationStatus,
		&res.Target.AuthorizationNote,
		&res.Target.AuthConfigEncrypted,
		&res.Target.AuthConfigNonce,
		&res.Target.IsPrivateLab,
		&endpointsRaw,
		&res.Target.ValidationStatus,
		&lastValidatedAt,
		&res.Target.CreatedAt,
		&res.Target.UpdatedAt,
		&res.ProjectOwner,
		&res.ProjectStatus,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return WithProjectState{}, ErrNotFound
		}
		return WithProjectState{}, fmt.Errorf("query target with owner: %w", err)
	}

	if err := finalizeScannedTarget(&res.Target, webURL, repoURL, defaultBranch, lastValidatedAt, endpointsRaw); err != nil {
		return WithProjectState{}, err
	}
	return res, nil
}

// UpdateParams holds updated row fields for UpdateTx.
type UpdateParams struct {
	ID                  string
	Name                string
	WebURL              *string
	RepoURL             *string
	DefaultBranch       *string
	AuthorizationStatus string
	AuthorizationNote   string
	AuthConfigEncrypted []byte
	AuthConfigNonce     []byte
	IsPrivateLab        bool
	PrivateLabEndpoints []ssrf.LabEndpoint
	ValidationStatus    string
	LastValidatedAt     *time.Time
}

// UpdateTx persists updated target metadata and encrypted credentials inside tx.
func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, p UpdateParams) (Target, error) {
	if tx == nil {
		return Target{}, ErrNilTx
	}

	endpointsJSON, err := marshalEndpointsJSON(p.PrivateLabEndpoints)
	if err != nil {
		return Target{}, err
	}

	const updateSQL = `
UPDATE project_targets
SET name = $2,
    web_url = $3,
    repo_url = $4,
    default_branch = $5,
    authorization_status = $6,
    authorization_note = $7,
    auth_config_encrypted = $8,
    auth_config_nonce = $9,
    is_private_lab = $10,
    private_lab_endpoints = $11::jsonb,
    validation_status = $12,
    last_validated_at = $13,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + targetReturningColumns

	row := tx.QueryRowContext(
		ctx,
		updateSQL,
		p.ID,
		p.Name,
		p.WebURL,
		p.RepoURL,
		p.DefaultBranch,
		p.AuthorizationStatus,
		p.AuthorizationNote,
		nilIfEmpty(p.AuthConfigEncrypted),
		nilIfEmpty(p.AuthConfigNonce),
		p.IsPrivateLab,
		endpointsJSON,
		p.ValidationStatus,
		p.LastValidatedAt,
	)
	t, err := scanTarget(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Target{}, ErrNotFound
		}
		return Target{}, fmt.Errorf("update project_target: %w", err)
	}
	return t, nil
}

// UpdateValidationTx records the outcome of POST /targets/{targetId}/validate inside tx.
func (r *Repository) UpdateValidationTx(ctx context.Context, tx *sql.Tx, targetID, status string, checkedAt time.Time) (Target, error) {
	if tx == nil {
		return Target{}, ErrNilTx
	}

	const sqlUpdate = `
UPDATE project_targets
SET validation_status = $2,
    last_validated_at = $3,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + targetReturningColumns

	t, err := scanTarget(tx.QueryRowContext(ctx, sqlUpdate, targetID, status, checkedAt.UTC()))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Target{}, ErrNotFound
		}
		return Target{}, fmt.Errorf("update target validation status: %w", err)
	}
	return t, nil
}

// UpdateDefaultScopeHostsTx keeps allowed_hosts synchronized when target host changes during Update.
func (r *Repository) UpdateDefaultScopeHostsTx(ctx context.Context, tx *sql.Tx, targetID, updatedBy string, allowedHosts []string) error {
	if tx == nil {
		return ErrNilTx
	}
	if allowedHosts == nil {
		allowedHosts = []string{}
	}
	hostsJSON, err := json.Marshal(allowedHosts)
	if err != nil {
		return fmt.Errorf("marshal updated allowed_hosts: %w", err)
	}
	const sqlUpdate = `
UPDATE target_scopes
SET allowed_hosts = $2::jsonb,
    updated_by = $3::uuid,
    updated_at = NOW()
WHERE target_id = $1::uuid`
	if _, err := tx.ExecContext(ctx, sqlUpdate, targetID, string(hostsJSON), updatedBy); err != nil {
		return fmt.Errorf("update target_scope allowed_hosts: %w", err)
	}
	return nil
}

// DeleteTx deletes a target row inside tx.
func (r *Repository) DeleteTx(ctx context.Context, tx *sql.Tx, targetID string) error {
	if tx == nil {
		return ErrNilTx
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM project_targets WHERE id = $1::uuid`, targetID)
	if err != nil {
		return fmt.Errorf("delete project_target: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete target rows affected: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanTarget(s scanner) (Target, error) {
	var t Target
	var webURL, repoURL, defaultBranch sql.NullString
	var lastValidatedAt sql.NullTime
	var endpointsRaw []byte

	err := s.Scan(
		&t.ID,
		&t.ProjectID,
		&t.TargetType,
		&t.Name,
		&webURL,
		&repoURL,
		&defaultBranch,
		&t.AuthorizationStatus,
		&t.AuthorizationNote,
		&t.AuthConfigEncrypted,
		&t.AuthConfigNonce,
		&t.IsPrivateLab,
		&endpointsRaw,
		&t.ValidationStatus,
		&lastValidatedAt,
		&t.CreatedAt,
		&t.UpdatedAt,
	)
	if err != nil {
		return Target{}, err
	}
	if err := finalizeScannedTarget(&t, webURL, repoURL, defaultBranch, lastValidatedAt, endpointsRaw); err != nil {
		return Target{}, err
	}
	return t, nil
}

func finalizeScannedTarget(
	t *Target,
	webURL, repoURL, defaultBranch sql.NullString,
	lastValidatedAt sql.NullTime,
	endpointsRaw []byte,
) error {
	if webURL.Valid {
		v := webURL.String
		t.WebURL = &v
	}
	if repoURL.Valid {
		v := repoURL.String
		t.RepoURL = &v
	}
	if defaultBranch.Valid {
		v := defaultBranch.String
		t.DefaultBranch = &v
	}
	if lastValidatedAt.Valid {
		ts := lastValidatedAt.Time.UTC()
		t.LastValidatedAt = &ts
	}
	t.HasAuthConfig = len(t.AuthConfigEncrypted) > 0 && len(t.AuthConfigNonce) > 0
	t.CreatedAt = t.CreatedAt.UTC()
	t.UpdatedAt = t.UpdatedAt.UTC()

	endpoints := make([]ssrf.LabEndpoint, 0)
	if len(endpointsRaw) > 0 {
		if err := json.Unmarshal(endpointsRaw, &endpoints); err != nil {
			return fmt.Errorf("unmarshal private_lab_endpoints: %w", err)
		}
	}
	t.PrivateLabEndpoints = endpoints
	return nil
}

func marshalEndpointsJSON(endpoints []ssrf.LabEndpoint) (string, error) {
	if len(endpoints) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(endpoints)
	if err != nil {
		return "", fmt.Errorf("marshal private_lab_endpoints: %w", err)
	}
	return string(b), nil
}

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}
