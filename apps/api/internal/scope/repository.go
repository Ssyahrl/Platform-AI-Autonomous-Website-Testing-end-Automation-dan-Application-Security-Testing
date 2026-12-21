package scope

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const scopeReturningColumns = `
    id::text,
    target_id::text,
    allowed_hosts,
    include_paths,
    exclude_paths,
    allowed_methods,
    allow_active_scan,
    max_requests_per_sec,
    max_crawl_depth,
    repo_max_size_mb,
    repo_max_extracted_mb,
    repo_max_file_count,
    repo_max_single_file_kb,
    repo_exclude_globs,
    privacy_level,
    allow_auto_register,
    consent_policy,
    updated_at`

// Repository manages PostgreSQL persistence for the target_scopes table.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed scope Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetByTargetID returns the scope configuration for targetID or ErrNotFound.
func (r *Repository) GetByTargetID(ctx context.Context, targetID string) (Scope, error) {
	const querySQL = `
SELECT` + scopeReturningColumns + `
FROM target_scopes
WHERE target_id = $1::uuid`

	s, err := scanScope(r.db.QueryRowContext(ctx, querySQL, targetID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Scope{}, ErrNotFound
		}
		return Scope{}, fmt.Errorf("query target_scope: %w", err)
	}
	return s, nil
}

// GetForUpdateTx acquires a row-level FOR UPDATE lock on target_scopes inside tx.
func (r *Repository) GetForUpdateTx(ctx context.Context, tx *sql.Tx, targetID string) (Scope, error) {
	if tx == nil {
		return Scope{}, ErrNilTx
	}

	const querySQL = `
SELECT` + scopeReturningColumns + `
FROM target_scopes
WHERE target_id = $1::uuid
FOR UPDATE`

	s, err := scanScope(tx.QueryRowContext(ctx, querySQL, targetID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Scope{}, ErrNotFound
		}
		return Scope{}, fmt.Errorf("lock target_scope: %w", err)
	}
	return s, nil
}

// UpdateTx updates the target_scopes row for targetID inside tx.
func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, targetID, updatedBy string, in NormalizedUpdate) (Scope, error) {
	if tx == nil {
		return Scope{}, ErrNilTx
	}

	hostsJSON, err := marshalStringArray(in.AllowedHosts)
	if err != nil {
		return Scope{}, err
	}
	incJSON, err := marshalStringArray(in.IncludePaths)
	if err != nil {
		return Scope{}, err
	}
	excJSON, err := marshalStringArray(in.ExcludePaths)
	if err != nil {
		return Scope{}, err
	}
	methodsJSON, err := marshalStringArray(in.AllowedMethods)
	if err != nil {
		return Scope{}, err
	}
	globsJSON, err := marshalStringArray(in.RepoExcludeGlobs)
	if err != nil {
		return Scope{}, err
	}

	const updateSQL = `
UPDATE target_scopes
SET allowed_hosts = $2::jsonb,
    include_paths = $3::jsonb,
    exclude_paths = $4::jsonb,
    allowed_methods = $5::jsonb,
    allow_active_scan = $6,
    max_requests_per_sec = $7,
    max_crawl_depth = $8,
    repo_max_size_mb = $9,
    repo_max_extracted_mb = $10,
    repo_max_file_count = $11,
    repo_max_single_file_kb = $12,
    repo_exclude_globs = $13::jsonb,
    privacy_level = $14,
    allow_auto_register = $15,
    consent_policy = $16,
    updated_by = $17::uuid,
    updated_at = NOW()
WHERE target_id = $1::uuid
RETURNING` + scopeReturningColumns

	s, err := scanScope(tx.QueryRowContext(
		ctx,
		updateSQL,
		targetID,
		hostsJSON,
		incJSON,
		excJSON,
		methodsJSON,
		in.AllowActiveScan,
		in.MaxRequestsPerSec,
		in.MaxCrawlDepth,
		in.RepoMaxSizeMB,
		in.RepoMaxExtractedMB,
		in.RepoMaxFileCount,
		in.RepoMaxSingleFileKB,
		globsJSON,
		in.PrivacyLevel,
		in.AllowAutoRegister,
		in.ConsentPolicy,
		updatedBy,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Scope{}, ErrNotFound
		}
		return Scope{}, fmt.Errorf("update target_scope: %w", err)
	}
	return s, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanScope(sc scanner) (Scope, error) {
	var s Scope
	var hostsRaw, incRaw, excRaw, methodsRaw, globsRaw []byte

	err := sc.Scan(
		&s.ID,
		&s.TargetID,
		&hostsRaw,
		&incRaw,
		&excRaw,
		&methodsRaw,
		&s.AllowActiveScan,
		&s.MaxRequestsPerSec,
		&s.MaxCrawlDepth,
		&s.RepoMaxSizeMB,
		&s.RepoMaxExtractedMB,
		&s.RepoMaxFileCount,
		&s.RepoMaxSingleFileKB,
		&globsRaw,
		&s.PrivacyLevel,
		&s.AllowAutoRegister,
		&s.ConsentPolicy,
		&s.UpdatedAt,
	)
	if err != nil {
		return Scope{}, err
	}

	if s.AllowedHosts, err = unmarshalStringArray(hostsRaw); err != nil {
		return Scope{}, fmt.Errorf("unmarshal allowed_hosts: %w", err)
	}
	if s.IncludePaths, err = unmarshalStringArray(incRaw); err != nil {
		return Scope{}, fmt.Errorf("unmarshal include_paths: %w", err)
	}
	if s.ExcludePaths, err = unmarshalStringArray(excRaw); err != nil {
		return Scope{}, fmt.Errorf("unmarshal exclude_paths: %w", err)
	}
	if s.AllowedMethods, err = unmarshalStringArray(methodsRaw); err != nil {
		return Scope{}, fmt.Errorf("unmarshal allowed_methods: %w", err)
	}
	if s.RepoExcludeGlobs, err = unmarshalStringArray(globsRaw); err != nil {
		return Scope{}, fmt.Errorf("unmarshal repo_exclude_globs: %w", err)
	}
	s.UpdatedAt = s.UpdatedAt.UTC()
	return s, nil
}

func marshalStringArray(vals []string) (string, error) {
	if vals == nil {
		vals = []string{}
	}
	b, err := json.Marshal(vals)
	if err != nil {
		return "", fmt.Errorf("marshal string array: %w", err)
	}
	return string(b), nil
}

func unmarshalStringArray(raw []byte) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0)
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}
