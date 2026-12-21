package auditlog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Service coordinates validated, transactional, hash-chained audit logging.
type Service struct {
	db   *sql.DB
	repo *Repository
}

// NewService constructs a Service from a *sql.DB and a *Repository.
func NewService(db *sql.DB, repo *Repository) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		var err error
		repo, err = NewRepository(db)
		if err != nil {
			return nil, err
		}
	}
	return &Service{
		db:   db,
		repo: repo,
	}, nil
}

// New constructs a Service with a default PostgreSQL Repository backed by db.
func New(db *sql.DB) (*Service, error) {
	repo, err := NewRepository(db)
	if err != nil {
		return nil, err
	}
	return NewService(db, repo)
}

// RecordTx validates input and appends an immutable audit log entry inside the
// caller-supplied transaction tx. RecordTx never commits or rolls back tx; the
// caller retains full ownership of the transaction lifecycle.
func (s *Service) RecordTx(ctx context.Context, tx *sql.Tx, input EntryInput) (Entry, error) {
	if tx == nil {
		return Entry{}, ErrNilTx
	}
	norm, err := normalizeEntryInput(input)
	if err != nil {
		return Entry{}, err
	}
	return s.repo.InsertTx(ctx, tx, norm)
}

// Record opens a dedicated PostgreSQL transaction, records the audit log entry
// via RecordTx under pg_advisory_xact_lock, and commits atomically.
func (s *Service) Record(ctx context.Context, input EntryInput) (Entry, error) {
	norm, err := normalizeEntryInput(input)
	if err != nil {
		return Entry{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Entry{}, fmt.Errorf("begin audit_logs transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	entry, err := s.repo.InsertTx(ctx, tx, norm)
	if err != nil {
		return Entry{}, err
	}

	if err := tx.Commit(); err != nil {
		return Entry{}, fmt.Errorf("commit audit_logs transaction: %w", err)
	}
	return entry, nil
}

// List returns paginated audit log entries matching filter.
func (s *Service) List(ctx context.Context, filter Filter) (ListResult, error) {
	normFilter, err := normalizeFilter(filter)
	if err != nil {
		return ListResult{}, err
	}
	return s.repo.List(ctx, normFilter)
}

// VerifyChain reads the full audit_logs table ordered strictly by ascending id
// and verifies every prev_hash link and recomputed SHA-256 entry_hash.
// It returns the number of verified entries when intact.
func (s *Service) VerifyChain(ctx context.Context) (int, error) {
	entries, err := s.repo.ListAllOrderedByID(ctx)
	if err != nil {
		return 0, err
	}
	if err := VerifyEntries(entries); err != nil {
		return 0, err
	}
	if len(entries) > 0 && entries[0].PrevHash != nil {
		return 0, errors.New("auditlog: first persisted record has non-nil prev_hash")
	}
	return len(entries), nil
}
