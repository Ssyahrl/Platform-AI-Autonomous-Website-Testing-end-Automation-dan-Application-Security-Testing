package scope

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ApprovalInvalidator atomically invalidates unconsumed approvals inside an active transaction.
type ApprovalInvalidator interface {
	InvalidateByTargetTx(ctx context.Context, tx *sql.Tx, actorID string, actorIP *string, projectID string, targetID string, reason string) ([]string, error)
}

// ServiceOption customizes optional Service dependencies.
type ServiceOption func(*Service)

// WithApprovalInvalidator attaches an atomic approval invalidator invoked on scope updates.
func WithApprovalInvalidator(inv ApprovalInvalidator) ServiceOption {
	return func(s *Service) {
		if inv != nil {
			s.approvalInvalidator = inv
		}
	}
}

// TargetStore provides transactional lookup of the target row and owning project state.
type TargetStore interface {
	GetWithOwner(ctx context.Context, targetID string) (target.WithProjectState, error)
	GetWithOwnerForUpdateTx(ctx context.Context, tx *sql.Tx, targetID string) (target.WithProjectState, error)
}

// Service implements target scope retrieval, SSRF-bound scope updates, and audit logging.
type Service struct {
	db                  *sql.DB
	repo                *Repository
	targets             TargetStore
	audit               AuditRecorder
	policy              ssrf.IPPolicy
	approvalInvalidator ApprovalInvalidator
}

// NewService constructs a scope Service.
func NewService(
	db *sql.DB,
	repo *Repository,
	targets TargetStore,
	audit AuditRecorder,
	policy ssrf.IPPolicy,
	opts ...ServiceOption,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("scope: repository must not be nil")
	}
	if targets == nil {
		return nil, errors.New("scope: target store must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	if !policy.LabSubnet.IsValid() || !policy.WorkerInternalSubnet.IsValid() {
		return nil, errors.New("scope: invalid SSRF IPPolicy subnets")
	}
	s := &Service{
		db:      db,
		repo:    repo,
		targets: targets,
		audit:   audit,
		policy:  policy,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// Get returns the target's scope after verifying ownership.
// Read operations never emit mutation audit logs.
func (s *Service) Get(ctx context.Context, actorID, rawTargetID string) (Scope, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Scope{}, ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return Scope{}, ErrValidation
	}

	tgtState, err := s.targets.GetWithOwner(ctx, targetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return Scope{}, ErrNotFound
		}
		return Scope{}, fmt.Errorf("lookup target for scope get: %w", err)
	}
	if tgtState.ProjectOwner != normActor {
		return Scope{}, ErrForbidden
	}

	return s.repo.GetByTargetID(ctx, targetID)
}

// Update validates scope boundaries against the registered target & SSRF policy,
// updates target_scopes, and logs target_scope.updated inside one PostgreSQL transaction.
func (s *Service) Update(ctx context.Context, actor ActorContext, rawTargetID string, in UpdateInput) (UpdateResult, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return UpdateResult{}, ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return UpdateResult{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("begin update target_scope tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	tgtState, err := s.targets.GetWithOwnerForUpdateTx(ctx, tx, targetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return UpdateResult{}, ErrNotFound
		}
		return UpdateResult{}, fmt.Errorf("lock target for scope update: %w", err)
	}
	if tgtState.ProjectOwner != actorID {
		return UpdateResult{}, ErrForbidden
	}
	if tgtState.ProjectStatus == project.StatusArchived {
		return UpdateResult{}, ErrProjectArchived
	}

	cur, err := s.repo.GetForUpdateTx(ctx, tx, targetID)
	if err != nil {
		return UpdateResult{}, err
	}

	norm, err := ValidateAndNormalizeUpdate(tgtState.Target, cur, in, s.policy)
	if err != nil {
		return UpdateResult{}, err
	}

	changedFields := diffScopeFields(cur, norm)

	updated, err := s.repo.UpdateTx(ctx, tx, targetID, actorID, norm)
	if err != nil {
		return UpdateResult{}, err
	}

	invalidatedIDs := []string{}
	if len(changedFields) > 0 && s.approvalInvalidator != nil {
		invalidated, invErr := s.approvalInvalidator.InvalidateByTargetTx(
			ctx, tx, actorID, actor.ActorIP, tgtState.Target.ProjectID, updated.TargetID, "target_scope_updated",
		)
		if invErr != nil {
			return UpdateResult{}, fmt.Errorf("invalidate target_scope approvals: %w", invErr)
		}
		if len(invalidated) > 0 {
			invalidatedIDs = invalidated
		}
	}

	projID := tgtState.Target.ProjectID
	meta := map[string]any{
		"target_id":            updated.TargetID,
		"target_type":          tgtState.Target.TargetType,
		"changed_fields":       changedFields,
		"allowed_hosts":        updated.AllowedHosts,
		"allow_active_scan":    updated.AllowActiveScan,
		"max_requests_per_sec": updated.MaxRequestsPerSec,
		"max_crawl_depth":      updated.MaxCrawlDepth,
		"privacy_level":        updated.PrivacyLevel,
		"allow_auto_register":  updated.AllowAutoRegister,
		"consent_policy":       updated.ConsentPolicy,
	}
	if tgtState.Target.TargetType == target.TypeGitHubRepo {
		meta["repo_max_size_mb"] = updated.RepoMaxSizeMB
		meta["repo_max_extracted_mb"] = updated.RepoMaxExtractedMB
		meta["repo_max_file_count"] = updated.RepoMaxFileCount
		meta["repo_max_single_file_kb"] = updated.RepoMaxSingleFileKB
	}
	if len(invalidatedIDs) > 0 {
		meta["invalidated_approval_ids"] = invalidatedIDs
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target_scope.updated",
		EntityType: "target_scopes",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata:   meta,
	}); err != nil {
		return UpdateResult{}, fmt.Errorf("record target_scope.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return UpdateResult{}, fmt.Errorf("commit update target_scope tx: %w", err)
	}

	return UpdateResult{
		Scope:                  updated,
		InvalidatedApprovalIDs: invalidatedIDs,
	}, nil
}

func diffScopeFields(cur Scope, next NormalizedUpdate) []string {
	changed := make([]string, 0, 13)
	if !slices.Equal(cur.AllowedHosts, next.AllowedHosts) {
		changed = append(changed, "allowed_hosts")
	}
	if !slices.Equal(cur.IncludePaths, next.IncludePaths) {
		changed = append(changed, "include_paths")
	}
	if !slices.Equal(cur.ExcludePaths, next.ExcludePaths) {
		changed = append(changed, "exclude_paths")
	}
	if !slices.Equal(cur.AllowedMethods, next.AllowedMethods) {
		changed = append(changed, "allowed_methods")
	}
	if cur.AllowActiveScan != next.AllowActiveScan {
		changed = append(changed, "allow_active_scan")
	}
	if cur.MaxRequestsPerSec != next.MaxRequestsPerSec {
		changed = append(changed, "max_requests_per_sec")
	}
	if cur.MaxCrawlDepth != next.MaxCrawlDepth {
		changed = append(changed, "max_crawl_depth")
	}
	if cur.RepoMaxSizeMB != next.RepoMaxSizeMB {
		changed = append(changed, "repo_max_size_mb")
	}
	if cur.RepoMaxExtractedMB != next.RepoMaxExtractedMB {
		changed = append(changed, "repo_max_extracted_mb")
	}
	if cur.RepoMaxFileCount != next.RepoMaxFileCount {
		changed = append(changed, "repo_max_file_count")
	}
	if cur.RepoMaxSingleFileKB != next.RepoMaxSingleFileKB {
		changed = append(changed, "repo_max_single_file_kb")
	}
	if !slices.Equal(cur.RepoExcludeGlobs, next.RepoExcludeGlobs) {
		changed = append(changed, "repo_exclude_globs")
	}
	if cur.PrivacyLevel != next.PrivacyLevel {
		changed = append(changed, "privacy_level")
	}
	if cur.AllowAutoRegister != next.AllowAutoRegister {
		changed = append(changed, "allow_auto_register")
	}
	if cur.ConsentPolicy != next.ConsentPolicy {
		changed = append(changed, "consent_policy")
	}
	return changed
}
