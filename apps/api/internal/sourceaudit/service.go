package sourceaudit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

type Service struct {
	db    *sql.DB
	repo  *Repository
	audit AuditRecorder
}

func NewService(db *sql.DB, repo *Repository, audit AuditRecorder) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("sourceaudit: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	return &Service{db: db, repo: repo, audit: audit}, nil
}

func (s *Service) LookupFindingOwnerID(ctx context.Context, rawFindingID string) (string, error) {
	id, ok := project.NormalizeUUID(rawFindingID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetFindingOwnerID(ctx, id)
}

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
	st, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return ListResult{}, err
	}
	if st.OwnerID != normActor {
		return ListResult{}, ErrForbidden
	}
	return s.repo.ListByProject(ctx, projectID, normFilter)
}

func (s *Service) ListForExport(ctx context.Context, actorID, rawProjectID string, filter ListFilter, maxRows int) ([]Finding, bool, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return nil, false, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return nil, false, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return nil, false, err
	}
	st, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return nil, false, err
	}
	if st.OwnerID != normActor {
		return nil, false, ErrForbidden
	}
	return s.repo.ListForExport(ctx, projectID, normFilter, maxRows)
}

func (s *Service) GetDetail(ctx context.Context, actorID, rawFindingID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	findingID, ok := project.NormalizeUUID(rawFindingID)
	if !ok {
		return Detail{}, ErrValidation
	}
	detail, ownerID, err := s.repo.GetDetailWithOwner(ctx, findingID)
	if err != nil {
		return Detail{}, err
	}
	if ownerID != normActor {
		return Detail{}, ErrForbidden
	}
	return detail, nil
}

func (s *Service) Update(ctx context.Context, actor ActorContext, rawFindingID string, in UpdateInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	findingID, ok := project.NormalizeUUID(rawFindingID)
	if !ok {
		return Detail{}, ErrValidation
	}
	st := strings.TrimSpace(in.Status)
	if !IsValidStatus(st) {
		return Detail{}, fmt.Errorf("%w: invalid status", ErrValidation)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin update source_audit_finding tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	cur, ps, err := s.repo.LockForUpdateTx(ctx, tx, findingID)
	if err != nil {
		return Detail{}, err
	}
	if ps.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if ps.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}

	prevStatus := cur.Status
	cur.Status = st
	if in.TriageNote != nil {
		n, err := NormalizeText(*in.TriageNote, MaxNoteLength)
		if err != nil {
			return Detail{}, err
		}
		cur.TriageNote = n
	}

	updated, err := s.repo.UpdateTx(ctx, tx, cur)
	if err != nil {
		return Detail{}, err
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "source_audit_finding.triaged",
		EntityType: "source_audit_findings",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"previous_status": prevStatus,
			"status":          updated.Status,
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record source_audit_finding.triaged audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit update source_audit_finding tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, updated.ID)
}
