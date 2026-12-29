package secassessment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

// BlobIntegrityVerifier re-reads the physical artifact blob on disk and compares its
// actual SHA-256 digest against the expected digest stored in PostgreSQL.
type BlobIntegrityVerifier func(ctx context.Context, storagePath, expectedSHA256 string) error

// NewLocalFSBlobVerifier returns a BlobIntegrityVerifier backed by evidence.LocalFSStore.OpenVerified.
func NewLocalFSBlobVerifier(store *evidence.LocalFSStore) BlobIntegrityVerifier {
	if store == nil {
		return nil
	}
	return func(ctx context.Context, storagePath, expectedSHA256 string) error {
		rc, _, err := store.OpenVerified(ctx, storagePath, expectedSHA256)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		if _, err := io.Copy(io.Discard, rc); err != nil {
			return err
		}
		return nil
	}
}

// AssessAndPersistProofOfImpactInput drives end-to-end Stage 3 assessment backed by
// existing PostgreSQL evidence, finding_intel_verifications (00016), and audit_logs.
type AssessAndPersistProofOfImpactInput struct {
	ProjectID               string
	SourceTable             string
	FindingID               string
	ValidatorActor          string
	UserID                  *string
	ValidationMode          ValidationMode
	AuthorizedScopeVerified bool
	ApprovalVerified        bool
	NonDestructiveOnly      bool
	ExpectedBehavior        string
	ObservedBehavior        string
	ReproAttempts           int
	ReproSucceeded          int
	ExpectedArtifactDigests map[string]string
	BlobVerifier            BlobIntegrityVerifier
	DeterministicValidation *ValidatorOutput
	IdempotencyKey          *string
}

// loadLinkedArtifacts queries ONLY project-scoped evidence rows linked to the finding.
// When blobVerifier is non-nil, each physical artifact blob is re-read and re-hashed on disk.
func (s *VerificationStore) loadLinkedArtifacts(ctx context.Context, projectID, sourceTable, findingID string, expectedDigests map[string]string, blobVerifier BlobIntegrityVerifier) ([]EvidenceArtifact, []string, error) {
	relType := "security_finding"
	if sourceTable == SourceTableSourceAuditFindings {
		relType = "source_audit_finding"
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, evidence_type, file_name, mime_type, size_bytes, sha256_digest, COALESCE(storage_path, '')
		  FROM evidence
		 WHERE project_id = $1::uuid
		   AND related_finding_type = $2
		   AND related_finding_id = $3::uuid
		 ORDER BY created_at ASC, id ASC`, projectID, relType, findingID)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()

	var artifacts []EvidenceArtifact
	var refs []string
	for rows.Next() {
		var a EvidenceArtifact
		var storagePath string
		if err := rows.Scan(&a.EvidenceID, &a.EvidenceType, &a.FileName, &a.MimeType, &a.SizeBytes, &a.DigestSHA256, &storagePath); err != nil {
			return nil, nil, err
		}
		a.Source = "evidence_table:" + a.EvidenceType
		if exp, ok := expectedDigests[a.EvidenceID]; ok {
			a.ExpectedDigest = exp
		}
		if blobVerifier != nil && strings.TrimSpace(storagePath) != "" {
			if err := blobVerifier(ctx, storagePath, a.DigestSHA256); err != nil {
				// Signal integrity mismatch cleanly to ProofOfImpact by setting an unreachable expected digest.
				a.ExpectedDigest = "blob_integrity_failed:" + err.Error()
			}
		}
		artifacts = append(artifacts, a)
		refs = append(refs, a.EvidenceID)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return artifacts, refs, nil
}

// AssessAndPersistEvidenceValidation executes deterministic Proof of Impact against real
// PostgreSQL finding & evidence rows, then appends an EVIDENCE_VALIDATION row via the
// existing VerificationStore (00016). It NEVER auto-confirms Stage 4 or mutates raw findings.
func (s *VerificationStore) AssessAndPersistEvidenceValidation(
	ctx context.Context,
	reg *vulnintel.Registry,
	in AssessAndPersistProofOfImpactInput,
) (ProofOfImpactReport, VerificationRecord, bool, error) {
	if reg == nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, ErrNilVulnIntelRegistry
	}
	if isForbiddenConfirmer(in.ValidatorActor) {
		return ProofOfImpactReport{}, VerificationRecord{}, false, fmt.Errorf("%w: actor %q cannot run Stage 3 Proof of Impact", ErrLLMCannotConfirm, in.ValidatorActor)
	}
	normProj, tbl, normFinding, err := normalizeTarget(in.ProjectID, in.SourceTable, in.FindingID)
	if err != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, err
	}

	parent, err := s.loadParentFindingQ(ctx, s.db, normProj, tbl, normFinding, false)
	if err != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, err
	}
	prev, hasPrev, err := s.scanLatestTx(ctx, s.db, normProj, tbl, normFinding)
	if err != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, err
	}
	if !hasPrev {
		return ProofOfImpactReport{}, VerificationRecord{}, false, ErrVerificationNotFound
	}

	integrity, _, vErr := VerifyRawFindingDigest(prev.RawFindingDigestVersion, prev.RawFindingDigest, func() (string, error) {
		return parent.Digest, nil
	})
	if vErr != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, vErr
	}
	if integrity == DigestIntegrityUnknownVersion {
		return ProofOfImpactReport{}, VerificationRecord{}, false, fmt.Errorf("%w: %s", ErrUnknownDigestVersion, prev.RawFindingDigestVersion)
	}
	if integrity == DigestIntegrityMismatch {
		s.recordDigestMismatchAudit(ctx, normProj, tbl, normFinding, prev.RawFindingDigest, parent.Digest)
		return ProofOfImpactReport{}, VerificationRecord{}, false, fmt.Errorf("%w: raw finding drifted before Proof of Impact", ErrRawFindingDigestMismatch)
	}

	artifacts, refs, err := s.loadLinkedArtifacts(ctx, normProj, tbl, normFinding, in.ExpectedArtifactDigests, in.BlobVerifier)
	if err != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, err
	}

	enriched, err := EnrichFindingWithRegistry(reg, parent.AssessmentFinding)
	if err != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, err
	}

	report, err := AssessProofOfImpact(reg, ProofOfImpactRequest{
		ProjectID:               normProj,
		SourceTable:             tbl,
		FindingID:               normFinding,
		Finding:                 enriched,
		RawFindingIntegrity:     integrity,
		ValidatorActor:          strings.TrimSpace(in.ValidatorActor),
		ValidationMode:          in.ValidationMode,
		AuthorizedScopeVerified: in.AuthorizedScopeVerified,
		ApprovalVerified:        in.ApprovalVerified,
		NonDestructiveOnly:      in.NonDestructiveOnly,
		Artifacts:               artifacts,
		ExpectedBehavior:        in.ExpectedBehavior,
		ObservedBehavior:        in.ObservedBehavior,
		ReproAttempts:           in.ReproAttempts,
		ReproSucceeded:          in.ReproSucceeded,
		AssessedAt:              s.now(),
	})
	if err != nil {
		return ProofOfImpactReport{}, VerificationRecord{}, false, err
	}
	if in.DeterministicValidation != nil {
		detCopy := *in.DeterministicValidation
		report.DeterministicValidation = &detCopy
		if detCopy.ValidationStatus != "" {
			report.ValidatorName = "deterministic:" + detCopy.ValidatorID
		}
	}

	rec, idempotent, err := s.PersistEvidenceValidation(ctx, EvidenceValidationInput{
		ProjectID:      normProj,
		SourceTable:    tbl,
		FindingID:      normFinding,
		Status:         report.TargetEvidenceStage,
		ValidatorActor: report.ValidatorActor,
		UserID:         in.UserID,
		EvidenceRefs:   refs,
		IdempotencyKey: in.IdempotencyKey,
	})
	if err != nil {
		return report, VerificationRecord{}, false, err
	}

	if s.audit != nil && !idempotent {
		aCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, bErr := s.db.BeginTx(aCtx, nil)
		if bErr == nil {
			meta := map[string]any{
				"vulnerability_id":     report.VulnerabilityID,
				"vulnerability_class":  report.VulnerabilityClass,
				"validator_name":       report.ValidatorName,
				"decision":             string(report.Decision),
				"evidence_stage":       string(report.TargetEvidenceStage),
				"reproducibility":      string(report.Reproducibility),
				"completeness_score":   report.Completeness.Score,
				"validation_mode":      string(report.ValidationMode),
				"raw_integrity":        string(report.RawFindingIntegrity),
				"artifact_count":       len(report.EvidenceProvenance),
				"confirmation_remains": string(rec.ConfirmationStatus),
			}
			if report.DeterministicValidation != nil {
				meta["deterministic_validation"] = report.DeterministicValidation
			}
			_, _ = s.audit.RecordTx(aCtx, tx, auditlog.EntryInput{
				ActorID:    in.UserID,
				EventType:  "secassessment.proof_of_impact_assessed",
				EntityType: tbl,
				EntityID:   normFinding,
				ProjectID:  &normProj,
				Metadata:   meta,
			})
			_ = tx.Commit()
		}
	}

	return report, rec, idempotent, nil
}

// GetLatestDeterministicValidation returns the most recent persisted deterministic validator
// output recorded in append-only audit_logs for the given project-scoped finding, if any.
func (s *VerificationStore) GetLatestDeterministicValidation(ctx context.Context, projectID, sourceTable, findingID string) (*ValidatorOutput, error) {
	normProj, tbl, normFinding, err := normalizeTarget(projectID, sourceTable, findingID)
	if err != nil {
		return nil, err
	}
	var rawMeta []byte
	qErr := s.db.QueryRowContext(ctx, `
		SELECT metadata
		  FROM audit_logs
		 WHERE project_id = $1::uuid
		   AND entity_type = $2
		   AND entity_id = $3
		   AND event_type = 'secassessment.proof_of_impact_assessed'
		   AND metadata ? 'deterministic_validation'
		 ORDER BY id DESC
		 LIMIT 1`,
		normProj, tbl, normFinding,
	).Scan(&rawMeta)
	if qErr != nil || len(rawMeta) == 0 {
		return nil, nil
	}
	var envelope struct {
		DeterministicValidation *ValidatorOutput `json:"deterministic_validation"`
	}
	if uErr := json.Unmarshal(rawMeta, &envelope); uErr != nil {
		return nil, nil
	}
	return envelope.DeterministicValidation, nil
}
