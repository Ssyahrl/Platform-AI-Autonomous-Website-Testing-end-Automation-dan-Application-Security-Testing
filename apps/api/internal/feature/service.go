package feature

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// Service implements transactional business workflows, project ownership isolation,
// test-case history preservation, and audit trail recording for features.
type Service struct {
	db    *sql.DB
	repo  *Repository
	audit AuditRecorder
}

// NewService constructs a feature Service backed by PostgreSQL and audit logging.
func NewService(db *sql.DB, repo *Repository, audit AuditRecorder) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("feature: repository must not be nil")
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

// LookupFeatureOwnerID returns the owning user UUID for rawFeatureID or ErrNotFound/ErrValidation.
func (s *Service) LookupFeatureOwnerID(ctx context.Context, rawFeatureID string) (string, error) {
	featureID, ok := project.NormalizeUUID(rawFeatureID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetFeatureOwnerID(ctx, featureID)
}

// Create validates input, verifies parent project ownership & active status, verifies optional
// same-project provenance references, inserts the feature, and logs feature.created atomically.
func (s *Service) Create(ctx context.Context, actor ActorContext, rawProjectID string, in CreateInput) (Feature, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Feature{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return Feature{}, ErrValidation
	}
	norm, err := NormalizeCreateInput(in)
	if err != nil {
		return Feature{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Feature{}, fmt.Errorf("begin create feature tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	projState, err := s.repo.LockProjectTx(ctx, tx, projectID)
	if err != nil {
		return Feature{}, err
	}
	if projState.OwnerID != actorID {
		return Feature{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Feature{}, ErrProjectArchived
	}

	if norm.ExplorationID != nil {
		exists, err := s.repo.ExplorationExistsInProjectTx(ctx, tx, projectID, *norm.ExplorationID)
		if err != nil {
			return Feature{}, err
		}
		if !exists {
			return Feature{}, ErrInvalidProvenance
		}
	}
	if norm.SourceObservationID != nil {
		exists, obsExpID, err := s.repo.GetObservationExplorationTx(ctx, tx, projectID, *norm.SourceObservationID)
		if err != nil {
			return Feature{}, err
		}
		if !exists {
			return Feature{}, ErrInvalidProvenance
		}
		if norm.ExplorationID != nil && obsExpID != *norm.ExplorationID {
			return Feature{}, ErrInvalidProvenance
		}
	}

	created, err := s.repo.CreateTx(ctx, tx, projectID, norm)
	if err != nil {
		return Feature{}, err
	}

	meta := map[string]any{
		"name": created.Name,
	}
	if created.ExplorationID != nil {
		meta["exploration_id"] = *created.ExplorationID
	}
	if created.SourceObservationID != nil {
		meta["source_observation_id"] = *created.SourceObservationID
	}

	projID := created.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "feature.created",
		EntityType: "features",
		EntityID:   created.ID,
		ProjectID:  &projID,
		Metadata:   meta,
	}); err != nil {
		return Feature{}, fmt.Errorf("record feature.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Feature{}, fmt.Errorf("commit create feature tx: %w", err)
	}
	return created, nil
}

// List returns paginated features strictly belonging to rawProjectID after verifying ownership.
func (s *Service) List(ctx context.Context, actorID, rawProjectID string, filter ListFilter) (ListResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}

	state, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return ListResult{}, err
	}
	if state.OwnerID != normActor {
		return ListResult{}, ErrForbidden
	}

	return s.repo.ListByProject(ctx, projectID, normFilter)
}

// GetDetail returns Feature detail with linked test cases after verifying parent project ownership.
func (s *Service) GetDetail(ctx context.Context, actorID, rawFeatureID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	featureID, ok := project.NormalizeUUID(rawFeatureID)
	if !ok {
		return Detail{}, ErrValidation
	}

	detail, ownerID, err := s.repo.GetDetailWithOwner(ctx, featureID)
	if err != nil {
		return Detail{}, err
	}
	if ownerID != normActor {
		return Detail{}, ErrForbidden
	}
	return detail, nil
}

// Update atomically updates allowed fields (name, description) and logs feature.updated.
// It prevents cross-project mutations and refuses edits when the parent project is archived.
func (s *Service) Update(ctx context.Context, actor ActorContext, rawFeatureID string, in UpdateInput) (Feature, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Feature{}, ErrValidation
	}
	featureID, ok := project.NormalizeUUID(rawFeatureID)
	if !ok {
		return Feature{}, ErrValidation
	}
	norm, err := NormalizeUpdateInput(in)
	if err != nil {
		return Feature{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Feature{}, fmt.Errorf("begin update feature tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, err := s.repo.GetForUpdateTx(ctx, tx, featureID)
	if err != nil {
		return Feature{}, err
	}
	projState, err := s.repo.LockProjectTx(ctx, tx, existing.ProjectID)
	if err != nil {
		return Feature{}, err
	}
	if projState.OwnerID != actorID {
		return Feature{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Feature{}, ErrProjectArchived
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
		return existing, nil
	}

	updated, err := s.repo.UpdateTx(ctx, tx, existing.ProjectID, existing.ID, nextName, nextDesc)
	if err != nil {
		return Feature{}, err
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "feature.updated",
		EntityType: "features",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"changed_fields": changedFields,
			"name":           updated.Name,
		},
	}); err != nil {
		return Feature{}, fmt.Errorf("record feature.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Feature{}, fmt.Errorf("commit update feature tx: %w", err)
	}
	return updated, nil
}

// Delete removes an empty feature (zero linked test cases) inside a transaction and logs feature.deleted.
// Because migration 00010 does not define soft-archive columns on features and hard deleting a
// referenced feature would set test_cases.feature_id = NULL, losing grouping history, Delete rejects
// features that still have linked test cases with ErrFeatureHasTestCases.
func (s *Service) Delete(ctx context.Context, actor ActorContext, rawFeatureID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	featureID, ok := project.NormalizeUUID(rawFeatureID)
	if !ok {
		return ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete feature tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, err := s.repo.GetForUpdateTx(ctx, tx, featureID)
	if err != nil {
		return err
	}
	projState, err := s.repo.LockProjectTx(ctx, tx, existing.ProjectID)
	if err != nil {
		return err
	}
	if projState.OwnerID != actorID {
		return ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return ErrProjectArchived
	}

	linkedCount, err := s.repo.CountLinkedTestCasesTx(ctx, tx, existing.ProjectID, existing.ID)
	if err != nil {
		return err
	}
	if linkedCount > 0 {
		return ErrFeatureHasTestCases
	}

	if err := s.repo.DeleteTx(ctx, tx, existing.ProjectID, existing.ID); err != nil {
		return err
	}

	projID := existing.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "feature.deleted",
		EntityType: "features",
		EntityID:   existing.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"name": existing.Name,
		},
	}); err != nil {
		return fmt.Errorf("record feature.deleted audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete feature tx: %w", err)
	}
	return nil
}
