package defect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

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
		return nil, errors.New("defect: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	return &Service{db: db, repo: repo, audit: audit}, nil
}

func (s *Service) LookupDefectOwnerID(ctx context.Context, rawDefectID string) (string, error) {
	id, ok := project.NormalizeUUID(rawDefectID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetDefectOwnerID(ctx, id)
}

func (s *Service) CreateManual(ctx context.Context, actor ActorContext, rawProjectID string, in CreateManualInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return Detail{}, ErrValidation
	}
	norm, err := NormalizeCreateManualInput(in)
	if err != nil {
		return Detail{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin create manual defect tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	ps, err := s.repo.LockProjectTx(ctx, tx, projectID)
	if err != nil {
		return Detail{}, err
	}
	if ps.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if ps.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}

	refs, err := s.repo.VerifyExecutionRefsTx(ctx, tx, projectID, norm.ExecutionResultID, norm.TestCaseID, norm.TestCaseExecutionID)
	if err != nil {
		return Detail{}, err
	}

	created, err := s.repo.CreateManualTx(ctx, tx, projectID, actorID, refs, norm)
	if err != nil {
		return Detail{}, err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "defect.created",
		EntityType: "defects",
		EntityID:   created.ID,
		ProjectID:  &projectID,
		Metadata: map[string]any{
			"source_type":            created.SourceType,
			"defect_type":            created.DefectType,
			"priority":               created.Priority,
			"execution_result_id":    created.ExecutionResultID,
			"test_case_id":           created.TestCaseID,
			"test_case_execution_id": created.TestCaseExecutionID,
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record defect.created audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit create manual defect tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, created.ID)
}

// CreateAutomatedTx idempotently inserts a defect for a failed functional test_case_execution inside an active ingestion tx.
func (s *Service) CreateAutomatedTx(ctx context.Context, tx *sql.Tx, actorIP *string, in CreateAutomatedInput) (Defect, bool, error) {
	if tx == nil {
		return Defect{}, false, ErrNilTx
	}
	projID, ok := project.NormalizeUUID(in.ProjectID)
	if !ok {
		return Defect{}, false, ErrValidation
	}
	erID, ok := project.NormalizeUUID(in.ExecutionResultID)
	if !ok {
		return Defect{}, false, ErrValidation
	}
	tcID, ok := project.NormalizeUUID(in.TestCaseID)
	if !ok {
		return Defect{}, false, ErrValidation
	}
	tceID, ok := project.NormalizeUUID(in.TestCaseExecutionID)
	if !ok {
		return Defect{}, false, ErrValidation
	}
	title, err := NormalizeTitle(in.Title)
	if err != nil {
		return Defect{}, false, err
	}
	dt := strings.TrimSpace(in.DefectType)
	if !IsValidDefectType(dt) {
		dt = DefectTypeAssertion
	}
	pr := strings.TrimSpace(in.Priority)
	if !IsValidPriority(pr) {
		pr = PriorityHigh
	}
	desc, err := NormalizeText(in.Description, MaxTextLength)
	if err != nil {
		return Defect{}, false, err
	}
	expBeh, err := NormalizeText(in.ExpectedBehavior, MaxTextLength)
	if err != nil {
		return Defect{}, false, err
	}
	actBeh, err := NormalizeText(in.ActualBehavior, MaxTextLength)
	if err != nil {
		return Defect{}, false, err
	}

	cleanIn := CreateAutomatedInput{
		ProjectID:           projID,
		ExecutionResultID:   erID,
		TestCaseID:          tcID,
		TestCaseExecutionID: tceID,
		Title:               title,
		Description:         desc,
		DefectType:          dt,
		Priority:            pr,
		ExpectedBehavior:    expBeh,
		ActualBehavior:      actBeh,
		StepIndex:           in.StepIndex,
		CreatedBy:           in.CreatedBy,
	}

	d, created, err := s.repo.UpsertAutomatedTx(ctx, tx, cleanIn)
	if err != nil {
		return Defect{}, false, err
	}
	if created {
		if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
			ActorID:    in.CreatedBy,
			ActorIP:    actorIP,
			EventType:  "defect.auto_created",
			EntityType: "defects",
			EntityID:   d.ID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"source_type":            d.SourceType,
				"defect_type":            d.DefectType,
				"priority":               d.Priority,
				"execution_result_id":    d.ExecutionResultID,
				"test_case_id":           d.TestCaseID,
				"test_case_execution_id": d.TestCaseExecutionID,
			},
		}); err != nil {
			return Defect{}, false, fmt.Errorf("record defect.auto_created audit: %w", err)
		}
	}
	return d, created, nil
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

func (s *Service) ListForExport(ctx context.Context, actorID, rawProjectID string, filter ListFilter, maxRows int) ([]Defect, bool, error) {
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

func (s *Service) GetDetail(ctx context.Context, actorID, rawDefectID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	defectID, ok := project.NormalizeUUID(rawDefectID)
	if !ok {
		return Detail{}, ErrValidation
	}
	detail, ownerID, err := s.repo.GetDetailWithOwner(ctx, defectID)
	if err != nil {
		return Detail{}, err
	}
	if ownerID != normActor {
		return Detail{}, ErrForbidden
	}
	return detail, nil
}

func (s *Service) Update(ctx context.Context, actor ActorContext, rawDefectID string, in UpdateInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	defectID, ok := project.NormalizeUUID(rawDefectID)
	if !ok {
		return Detail{}, ErrValidation
	}
	if in.Status == nil && in.Priority == nil && in.DefectType == nil &&
		in.Title == nil && in.Description == nil &&
		in.ExpectedBehavior == nil && in.ActualBehavior == nil && in.TriageNote == nil {
		return Detail{}, fmt.Errorf("%w: at least one updatable field is required", ErrValidation)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin update defect tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	cur, ps, err := s.repo.LockForUpdateTx(ctx, tx, defectID)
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
	now := time.Now().UTC()
	if in.Status != nil {
		st := strings.TrimSpace(*in.Status)
		if !IsValidStatus(st) {
			return Detail{}, fmt.Errorf("%w: invalid status", ErrValidation)
		}
		cur.Status = st
		switch st {
		case StatusTriaged, StatusFalsePositive:
			if cur.TriagedAt == nil {
				t := now
				cur.TriagedAt = &t
			}
			cur.ResolvedAt = nil
		case StatusResolved:
			if cur.TriagedAt == nil {
				t := now
				cur.TriagedAt = &t
			}
			t := now
			cur.ResolvedAt = &t
		case StatusOpen:
			cur.ResolvedAt = nil
		}
	}
	if in.Priority != nil {
		pr := strings.TrimSpace(*in.Priority)
		if !IsValidPriority(pr) {
			return Detail{}, fmt.Errorf("%w: invalid priority", ErrValidation)
		}
		cur.Priority = pr
	}
	if in.DefectType != nil {
		dt := strings.TrimSpace(*in.DefectType)
		if !IsValidDefectType(dt) {
			return Detail{}, fmt.Errorf("%w: invalid defect_type", ErrValidation)
		}
		cur.DefectType = dt
	}
	if in.Title != nil {
		t, err := NormalizeTitle(*in.Title)
		if err != nil {
			return Detail{}, err
		}
		cur.Title = t
	}
	if in.Description != nil {
		v, err := NormalizeText(*in.Description, MaxTextLength)
		if err != nil {
			return Detail{}, err
		}
		cur.Description = v
	}
	if in.ExpectedBehavior != nil {
		v, err := NormalizeText(*in.ExpectedBehavior, MaxTextLength)
		if err != nil {
			return Detail{}, err
		}
		cur.ExpectedBehavior = v
	}
	if in.ActualBehavior != nil {
		v, err := NormalizeText(*in.ActualBehavior, MaxTextLength)
		if err != nil {
			return Detail{}, err
		}
		cur.ActualBehavior = v
	}
	if in.TriageNote != nil {
		v, err := NormalizeText(*in.TriageNote, MaxNoteLength)
		if err != nil {
			return Detail{}, err
		}
		cur.TriageNote = v
	}
	cur.UpdatedBy = &actorID

	updated, err := s.repo.UpdateTx(ctx, tx, cur)
	if err != nil {
		return Detail{}, err
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "defect.triaged",
		EntityType: "defects",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"previous_status": prevStatus,
			"status":          updated.Status,
			"priority":        updated.Priority,
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record defect.triaged audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit update defect tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, updated.ID)
}
