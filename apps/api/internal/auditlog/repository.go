package auditlog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// chainAdvisoryLockKey is a dedicated 64-bit PostgreSQL transaction-level
// advisory lock key ("SENTRIQ\x01") serializing audit_logs hash-chain appends.
const chainAdvisoryLockKey int64 = 0x53454e5452495101

// Repository handles PostgreSQL persistence and querying for immutable audit_logs.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed audit log Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// InsertTx acquires the transaction-scoped hash-chain advisory lock, reads the
// predecessor entry_hash strictly by monotonic id order, computes the new
// SHA-256 entry_hash, and inserts the row within tx without committing tx.
func (r *Repository) InsertTx(ctx context.Context, tx *sql.Tx, norm normalizedEntryInput) (Entry, error) {
	if tx == nil {
		return Entry{}, ErrNilTx
	}

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, chainAdvisoryLockKey); err != nil {
		return Entry{}, fmt.Errorf("acquire audit_logs advisory lock: %w", err)
	}

	var prevHash *string
	var latestHash string
	err := tx.QueryRowContext(ctx, `SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&latestHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		prevHash = nil
	case err != nil:
		return Entry{}, fmt.Errorf("read latest audit_logs entry_hash: %w", err)
	default:
		trimmed := strings.TrimSpace(latestHash)
		prevHash = &trimmed
	}

	entryHash, err := computeEntryHashWithCanonicalMeta(
		prevHash,
		norm.actorID,
		norm.actorIP,
		norm.eventType,
		norm.entityType,
		norm.entityID,
		norm.projectID,
		norm.canonicalMeta,
		norm.createdAt,
	)
	if err != nil {
		return Entry{}, fmt.Errorf("compute audit_logs entry_hash: %w", err)
	}

	const insertSQL = `
INSERT INTO audit_logs (
    actor_id,
    actor_ip,
    event_type,
    entity_type,
    entity_id,
    project_id,
    metadata,
    prev_hash,
    entry_hash,
    created_at
) VALUES (
    $1,
    $2,
    $3,
    $4,
    $5,
    $6,
    $7::jsonb,
    $8,
    $9,
    $10
)
RETURNING id, host(actor_ip), created_at`

	var (
		id          int64
		storedIP    sql.NullString
		persistedAt time.Time
	)
	err = tx.QueryRowContext(
		ctx,
		insertSQL,
		norm.actorID,
		norm.actorIP,
		norm.eventType,
		norm.entityType,
		norm.entityID,
		norm.projectID,
		string(norm.canonicalMeta),
		prevHash,
		entryHash,
		norm.createdAt,
	).Scan(&id, &storedIP, &persistedAt)
	if err != nil {
		return Entry{}, fmt.Errorf("insert audit_logs entry: %w", err)
	}

	var outIP *string
	if storedIP.Valid {
		ipCopy := storedIP.String
		outIP = &ipCopy
	}

	return Entry{
		ID:         id,
		ActorID:    cloneStringPtr(norm.actorID),
		ActorIP:    outIP,
		EventType:  norm.eventType,
		EntityType: norm.entityType,
		EntityID:   norm.entityID,
		ProjectID:  cloneStringPtr(norm.projectID),
		Metadata:   norm.metadata,
		PrevHash:   cloneStringPtr(prevHash),
		EntryHash:  entryHash,
		CreatedAt:  persistedAt.UTC().Truncate(time.Microsecond),
	}, nil
}

// List queries audit_logs using static parameterized filters and deterministic
// descending id ordering with 1-based pagination.
func (r *Repository) List(ctx context.Context, filter Filter) (ListResult, error) {
	const countSQL = `
SELECT COUNT(*)
FROM audit_logs
WHERE ($1::uuid IS NULL OR project_id = $1::uuid)
  AND ($2::uuid IS NULL OR actor_id = $2::uuid)
  AND ($3::text IS NULL OR event_type = $3)
  AND ($4::text IS NULL OR entity_type = $4)
  AND ($5::text IS NULL OR entity_id = $5)
  AND ($6::timestamptz IS NULL OR created_at >= $6::timestamptz)
  AND ($7::timestamptz IS NULL OR created_at <= $7::timestamptz)`

	var totalItems int
	err := r.db.QueryRowContext(
		ctx,
		countSQL,
		filter.ProjectID,
		filter.ActorID,
		filter.EventType,
		filter.EntityType,
		filter.EntityID,
		filter.From,
		filter.To,
	).Scan(&totalItems)
	if err != nil {
		return ListResult{}, fmt.Errorf("count audit_logs: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}

	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT
    id,
    actor_id::text,
    host(actor_ip),
    event_type,
    entity_type,
    entity_id,
    project_id::text,
    metadata,
    prev_hash,
    entry_hash,
    created_at
FROM audit_logs
WHERE ($1::uuid IS NULL OR project_id = $1::uuid)
  AND ($2::uuid IS NULL OR actor_id = $2::uuid)
  AND ($3::text IS NULL OR event_type = $3)
  AND ($4::text IS NULL OR entity_type = $4)
  AND ($5::text IS NULL OR entity_id = $5)
  AND ($6::timestamptz IS NULL OR created_at >= $6::timestamptz)
  AND ($7::timestamptz IS NULL OR created_at <= $7::timestamptz)
ORDER BY id DESC
LIMIT $8 OFFSET $9`

	rows, err := r.db.QueryContext(
		ctx,
		selectSQL,
		filter.ProjectID,
		filter.ActorID,
		filter.EventType,
		filter.EntityType,
		filter.EntityID,
		filter.From,
		filter.To,
		filter.Limit,
		offset,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("query audit_logs: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items, err := scanEntries(rows)
	if err != nil {
		return ListResult{}, err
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

// ListAllOrderedByID returns the complete audit log sequence ordered strictly
// by ascending primary key id for hash-chain verification.
func (r *Repository) ListAllOrderedByID(ctx context.Context) ([]Entry, error) {
	const sqlAll = `
SELECT
    id,
    actor_id::text,
    host(actor_ip),
    event_type,
    entity_type,
    entity_id,
    project_id::text,
    metadata,
    prev_hash,
    entry_hash,
    created_at
FROM audit_logs
ORDER BY id ASC`

	rows, err := r.db.QueryContext(ctx, sqlAll)
	if err != nil {
		return nil, fmt.Errorf("query audit_logs chain: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	return scanEntries(rows)
}

func scanEntries(rows *sql.Rows) ([]Entry, error) {
	items := make([]Entry, 0)
	for rows.Next() {
		var (
			e         Entry
			actorID   sql.NullString
			actorIP   sql.NullString
			projectID sql.NullString
			rawMeta   []byte
			prevHash  sql.NullString
			entryHash string
			createdAt time.Time
		)
		if err := rows.Scan(
			&e.ID,
			&actorID,
			&actorIP,
			&e.EventType,
			&e.EntityType,
			&e.EntityID,
			&projectID,
			&rawMeta,
			&prevHash,
			&entryHash,
			&createdAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit_logs row: %w", err)
		}

		if actorID.Valid {
			s := strings.ToLower(strings.TrimSpace(actorID.String))
			e.ActorID = &s
		}
		if actorIP.Valid {
			s := strings.TrimSpace(actorIP.String)
			e.ActorIP = &s
		}
		if projectID.Valid {
			s := strings.ToLower(strings.TrimSpace(projectID.String))
			e.ProjectID = &s
		}
		if prevHash.Valid {
			s := strings.TrimSpace(prevHash.String)
			e.PrevHash = &s
		}

		_, metaMap, err := canonicalizeRawJSONObject(rawMeta)
		if err != nil {
			return nil, fmt.Errorf("parse audit_logs metadata (id=%d): %w", e.ID, err)
		}
		e.Metadata = metaMap
		e.EntryHash = strings.TrimSpace(entryHash)
		e.CreatedAt = createdAt.UTC().Truncate(time.Microsecond)

		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit_logs rows: %w", err)
	}
	return items, nil
}

func cloneStringPtr(v *string) *string {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}
