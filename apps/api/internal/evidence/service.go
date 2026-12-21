package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// AuditRecorder captures append-only audit events for evidence operations.
type AuditRecorder interface {
	Record(ctx context.Context, in auditlog.EntryInput) (auditlog.Entry, error)
}

// TxAuditRecorder optionally records immutable audit events inside an active DB transaction.
type TxAuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// DownloadStream holds verified evidence metadata and an open integrity-checked reader.
type DownloadStream struct {
	Item      Item
	SizeBytes int64
	Reader    io.ReadCloser
}

// Service coordinates user-authenticated evidence listing and SHA-256 verified downloads.
type Service struct {
	repo  *Repository
	store BlobStore
	audit AuditRecorder
}

// NewService constructs an evidence Service.
func NewService(repo *Repository, store BlobStore, audit AuditRecorder) (*Service, error) {
	if repo == nil {
		return nil, fmt.Errorf("%w: evidence repository must not be nil", ErrValidation)
	}
	if store == nil {
		return nil, fmt.Errorf("%w: blob store must not be nil", ErrValidation)
	}
	if audit == nil {
		return nil, fmt.Errorf("%w: audit recorder must not be nil", ErrValidation)
	}
	return &Service{
		repo:  repo,
		store: store,
		audit: audit,
	}, nil
}

// LookupEvidenceOwnerID returns the owning project user ID for RequireResourceOwner middleware.
func (s *Service) LookupEvidenceOwnerID(ctx context.Context, rawEvidenceID string) (string, error) {
	return s.repo.GetOwnerByEvidenceID(ctx, rawEvidenceID)
}

// ListByExecution returns sanitized evidence metadata artifacts for actorID's execution.
func (s *Service) ListByExecution(ctx context.Context, actorID, executionID string) ([]Item, error) {
	return s.repo.ListByExecutionForOwner(ctx, actorID, executionID)
}

// OpenDownload enforces project ownership, verifies stored blob integrity via SHA-256 against
// the database record before returning any bytes, and logs download or integrity rejection to audit_logs.
func (s *Service) OpenDownload(ctx context.Context, rawActorID string, actorIP *string, rawEvidenceID string) (DownloadStream, error) {
	actorID, ok := project.NormalizeUUID(rawActorID)
	if !ok {
		return DownloadStream{}, ErrValidation
	}
	rec, err := s.repo.GetDownloadRecord(ctx, rawEvidenceID)
	if err != nil {
		return DownloadStream{}, err
	}
	if rec.OwnerID != actorID {
		return DownloadStream{}, ErrForbidden
	}

	expectedStorage, pathErr := ExpectedBlobStoragePath(rec.Item.ProjectID, rec.Item.SHA256Digest)
	if pathErr != nil || rec.Item.StoragePath != expectedStorage {
		projID := rec.Item.ProjectID
		_, _ = s.audit.Record(ctx, auditlog.EntryInput{
			ActorID:    &actorID,
			ActorIP:    actorIP,
			EventType:  "evidence.download_rejected",
			EntityType: "evidence",
			EntityID:   rec.Item.ID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id":    rec.ExecutionJobID,
				"execution_result_id": rec.Item.ExecutionResultID,
				"reason":              "storage_path_digest_mismatch",
			},
		})
		return DownloadStream{}, fmt.Errorf("%w: metadata storage_path does not match project_id and sha256_digest", ErrHashMismatch)
	}

	rc, actualSize, err := s.store.OpenVerified(ctx, rec.Item.StoragePath, rec.Item.SHA256Digest)
	if err != nil {
		projID := rec.Item.ProjectID
		reason := "storage_read_failed"
		if errors.Is(err, ErrHashMismatch) {
			reason = "sha256_integrity_mismatch"
		} else if errors.Is(err, ErrUnsafePath) {
			reason = "unsafe_path_or_symlink"
		} else if errors.Is(err, ErrNotFound) {
			reason = "blob_missing_on_storage"
		}
		_, _ = s.audit.Record(ctx, auditlog.EntryInput{
			ActorID:    &actorID,
			ActorIP:    actorIP,
			EventType:  "evidence.download_rejected",
			EntityType: "evidence",
			EntityID:   rec.Item.ID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id":    rec.ExecutionJobID,
				"execution_result_id": rec.Item.ExecutionResultID,
				"reason":              reason,
			},
		})
		if errors.Is(err, ErrNotFound) {
			return DownloadStream{}, ErrHashMismatch
		}
		return DownloadStream{}, err
	}

	if actualSize != rec.Item.SizeBytes {
		_ = rc.Close()
		projID := rec.Item.ProjectID
		_, _ = s.audit.Record(ctx, auditlog.EntryInput{
			ActorID:    &actorID,
			ActorIP:    actorIP,
			EventType:  "evidence.download_rejected",
			EntityType: "evidence",
			EntityID:   rec.Item.ID,
			ProjectID:  &projID,
			Metadata: map[string]any{
				"execution_job_id":    rec.ExecutionJobID,
				"execution_result_id": rec.Item.ExecutionResultID,
				"reason":              "size_mismatch",
			},
		})
		return DownloadStream{}, fmt.Errorf("%w: blob size %d != metadata size %d", ErrHashMismatch, actualSize, rec.Item.SizeBytes)
	}

	projID := rec.Item.ProjectID
	if _, err := s.audit.Record(ctx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actorIP,
		EventType:  "evidence.downloaded",
		EntityType: "evidence",
		EntityID:   rec.Item.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"execution_job_id":    rec.ExecutionJobID,
			"execution_result_id": rec.Item.ExecutionResultID,
			"evidence_type":       rec.Item.EvidenceType,
			"sha256_digest":       rec.Item.SHA256Digest,
			"size_bytes":          rec.Item.SizeBytes,
		},
	}); err != nil {
		_ = rc.Close()
		return DownloadStream{}, fmt.Errorf("record evidence.downloaded audit log: %w", err)
	}

	return DownloadStream{
		Item:      rec.Item,
		SizeBytes: actualSize,
		Reader:    rc,
	}, nil
}

// LinkToFinding atomically links an existing evidence item to a finding within the same project
// after verifying caller ownership and active project status.
func (s *Service) LinkToFinding(
	ctx context.Context,
	rawActorID string,
	actorIP *string,
	rawEvidenceID string,
	findingType string,
	rawFindingID string,
) (Item, error) {
	actorID, ok := project.NormalizeUUID(rawActorID)
	if !ok {
		return Item{}, ErrValidation
	}
	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return Item{}, fmt.Errorf("begin link evidence tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	updated, err := s.repo.LinkFindingTx(ctx, tx, actorID, rawEvidenceID, findingType, rawFindingID)
	if err != nil {
		return Item{}, err
	}

	projID := updated.ProjectID
	entry := auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actorIP,
		EventType:  "evidence.linked_finding",
		EntityType: "evidence",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"related_finding_type": findingType,
			"related_finding_id":   rawFindingID,
		},
	}
	if txAudit, ok := s.audit.(TxAuditRecorder); ok {
		if _, err := txAudit.RecordTx(ctx, tx, entry); err != nil {
			return Item{}, fmt.Errorf("record evidence.linked_finding audit: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return Item{}, fmt.Errorf("commit link evidence tx: %w", err)
	}
	if _, ok := s.audit.(TxAuditRecorder); !ok {
		_, _ = s.audit.Record(ctx, entry)
	}
	return updated, nil
}

// ListByFinding lists evidence items linked to a specific finding owned by actorID.
func (s *Service) ListByFinding(ctx context.Context, actorID, findingType, findingID string) ([]Item, error) {
	return s.repo.ListByFindingForOwner(ctx, actorID, findingType, findingID)
}
