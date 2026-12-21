package project

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// Service implements transactional business workflows and ownership rules for projects.
type Service struct {
	db    *sql.DB
	repo  *Repository
	audit AuditRecorder
}

// NewService constructs a project Service backed by PostgreSQL and audit logging.
func NewService(db *sql.DB, repo *Repository, audit AuditRecorder) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, fmt.Errorf("project: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	return &Service{
		db:    db,
		repo:  repo,
		audit: audit,
	}, nil
}

// LookupOwnerID returns the owning user UUID for a project or ErrNotFound / ErrValidation.
func (s *Service) LookupOwnerID(ctx context.Context, rawProjectID string) (string, error) {
	projectID, ok := NormalizeUUID(rawProjectID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetOwnerID(ctx, projectID)
}

// Create validates input, creates a project owned by actor.UserID, and records project.created atomically.
func (s *Service) Create(ctx context.Context, actor ActorContext, in CreateInput) (Project, error) {
	actorID, ok := NormalizeUUID(actor.UserID)
	if !ok {
		return Project{}, ErrValidation
	}
	norm, err := NormalizeCreateInput(in)
	if err != nil {
		return Project{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Project{}, fmt.Errorf("begin create project tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	proj, err := s.repo.CreateTx(ctx, tx, actorID, norm)
	if err != nil {
		return Project{}, err
	}

	projectID := proj.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "project.created",
		EntityType: "projects",
		EntityID:   proj.ID,
		ProjectID:  &projectID,
		Metadata: map[string]any{
			"name":   proj.Name,
			"status": proj.Status,
		},
	}); err != nil {
		return Project{}, fmt.Errorf("record project.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Project{}, fmt.Errorf("commit create project tx: %w", err)
	}
	return proj, nil
}

// List returns paginated projects strictly belonging to ownerID.
func (s *Service) List(ctx context.Context, ownerID string, filter ListFilter) (ListResult, error) {
	normOwner, ok := NormalizeUUID(ownerID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}
	return s.repo.ListByOwner(ctx, normOwner, normFilter)
}

// GetDetail returns project Detail after verifying project ownership.
func (s *Service) GetDetail(ctx context.Context, actorID, rawProjectID string) (Detail, error) {
	normActor, ok := NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	projectID, ok := NormalizeUUID(rawProjectID)
	if !ok {
		return Detail{}, ErrValidation
	}

	detail, err := s.repo.GetDetailByID(ctx, projectID)
	if err != nil {
		return Detail{}, err
	}
	if detail.CreatedBy != normActor {
		return Detail{}, ErrForbidden
	}
	return detail, nil
}

// Update atomically updates project metadata and logs project.updated if owned by actor.
func (s *Service) Update(ctx context.Context, actor ActorContext, rawProjectID string, in UpdateInput) (Project, error) {
	actorID, ok := NormalizeUUID(actor.UserID)
	if !ok {
		return Project{}, ErrValidation
	}
	projectID, ok := NormalizeUUID(rawProjectID)
	if !ok {
		return Project{}, ErrValidation
	}
	norm, err := NormalizeUpdateInput(in)
	if err != nil {
		return Project{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Project{}, fmt.Errorf("begin update project tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, err := s.repo.GetForUpdateTx(ctx, tx, projectID)
	if err != nil {
		return Project{}, err
	}
	if existing.CreatedBy != actorID {
		return Project{}, ErrForbidden
	}
	if existing.Status == StatusArchived {
		return Project{}, ErrArchived
	}

	nextName := existing.Name
	nextDesc := existing.Description
	changedFields := make([]string, 0, 2)
	if norm.Name != nil && *norm.Name != existing.Name {
		nextName = *norm.Name
		changedFields = append(changedFields, "name")
	}
	if norm.Description != nil && *norm.Description != existing.Description {
		nextDesc = *norm.Description
		changedFields = append(changedFields, "description")
	}

	if len(changedFields) == 0 {
		// No effective field changes; return current state without issuing a redundant write or audit row.
		return existing, nil
	}

	updated, err := s.repo.UpdateTx(ctx, tx, projectID, nextName, nextDesc)
	if err != nil {
		return Project{}, err
	}

	projID := updated.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "project.updated",
		EntityType: "projects",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"changed_fields": changedFields,
			"name":           updated.Name,
		},
	}); err != nil {
		return Project{}, fmt.Errorf("record project.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Project{}, fmt.Errorf("commit update project tx: %w", err)
	}
	return updated, nil
}

// Archive transitions an active project to archived status and records project.archived atomically.
// Archiving an already-archived owned project is idempotent and preserves the original archived_at timestamp.
func (s *Service) Archive(ctx context.Context, actor ActorContext, rawProjectID string) (Project, error) {
	actorID, ok := NormalizeUUID(actor.UserID)
	if !ok {
		return Project{}, ErrValidation
	}
	projectID, ok := NormalizeUUID(rawProjectID)
	if !ok {
		return Project{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Project{}, fmt.Errorf("begin archive project tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, err := s.repo.GetForUpdateTx(ctx, tx, projectID)
	if err != nil {
		return Project{}, err
	}
	if existing.CreatedBy != actorID {
		return Project{}, ErrForbidden
	}
	if existing.Status == StatusArchived {
		return existing, nil
	}

	archived, err := s.repo.ArchiveTx(ctx, tx, projectID)
	if err != nil {
		return Project{}, err
	}

	projID := archived.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "project.archived",
		EntityType: "projects",
		EntityID:   archived.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"name":   archived.Name,
			"status": archived.Status,
		},
	}); err != nil {
		return Project{}, fmt.Errorf("record project.archived audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Project{}, fmt.Errorf("commit archive project tx: %w", err)
	}
	return archived, nil
}

// IsNotFound reports whether err represents a missing project.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}
