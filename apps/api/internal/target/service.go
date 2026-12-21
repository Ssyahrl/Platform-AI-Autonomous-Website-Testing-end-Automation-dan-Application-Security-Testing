package target

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ApprovalInvalidator atomically invalidates unconsumed approvals inside an active transaction.
type ApprovalInvalidator interface {
	InvalidateByTargetTx(ctx context.Context, tx *sql.Tx, actorID string, actorIP *string, projectID string, targetID string, reason string) ([]string, error)
}

// SafeClientFactory builds SSRF-guarded HTTP clients for connectivity validation.
type SafeClientFactory func(cfg ssrf.ClientConfig) (*ssrf.SafeHTTPClient, error)

// ServiceOption customizes optional Service dependencies (primarily for testing).
type ServiceOption func(*Service)

// WithApprovalInvalidator attaches an atomic approval invalidator invoked on material target updates.
func WithApprovalInvalidator(inv ApprovalInvalidator) ServiceOption {
	return func(s *Service) {
		if inv != nil {
			s.approvalInvalidator = inv
		}
	}
}

// WithResolver overrides the DNS resolver used during SafeHTTPClient connectivity validation.
func WithResolver(r ssrf.Resolver) ServiceOption {
	return func(s *Service) {
		if r != nil {
			s.resolver = r
		}
	}
}

// WithSafeClientFactory overrides how SafeHTTPClient instances are constructed.
func WithSafeClientFactory(f SafeClientFactory) ServiceOption {
	return func(s *Service) {
		if f != nil {
			s.clientFactory = f
		}
	}
}

// WithClock overrides the clock used for timestamps during validation.
func WithClock(nowFn func() time.Time) ServiceOption {
	return func(s *Service) {
		if nowFn != nil {
			s.nowFn = nowFn
		}
	}
}

// Service implements transactional target management, SSRF structural/connectivity
// validation, Credential Vault encryption, ownership isolation, and audit logging.
type Service struct {
	db                  *sql.DB
	repo                *Repository
	audit               AuditRecorder
	vault               *crypto.Vault
	policy              ssrf.IPPolicy
	resolver            ssrf.Resolver
	clientFactory       SafeClientFactory
	nowFn               func() time.Time
	approvalInvalidator ApprovalInvalidator
}

// NewService constructs a target Service.
func NewService(
	db *sql.DB,
	repo *Repository,
	audit AuditRecorder,
	vault *crypto.Vault,
	policy ssrf.IPPolicy,
	opts ...ServiceOption,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("target: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	if vault == nil {
		return nil, ErrNilVault
	}
	if !policy.LabSubnet.IsValid() || !policy.WorkerInternalSubnet.IsValid() {
		return nil, errors.New("target: invalid SSRF IPPolicy subnets")
	}

	s := &Service{
		db:            db,
		repo:          repo,
		audit:         audit,
		vault:         vault,
		policy:        policy,
		resolver:      ssrf.StdResolver{},
		clientFactory: ssrf.NewSafeHTTPClient,
		nowFn:         time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// LookupProjectOwnerID returns the owning user UUID for a parent project ID.
func (s *Service) LookupProjectOwnerID(ctx context.Context, rawProjectID string) (string, error) {
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return "", ErrValidation
	}
	state, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return "", err
	}
	return state.OwnerID, nil
}

// LookupTargetOwnerID returns the owning user UUID for a target ID.
func (s *Service) LookupTargetOwnerID(ctx context.Context, rawTargetID string) (string, error) {
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetTargetOwnerID(ctx, targetID)
}

// ListByProject returns all targets in rawProjectID after verifying project ownership.
func (s *Service) ListByProject(ctx context.Context, actorID, rawProjectID string) ([]Target, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return nil, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return nil, ErrValidation
	}

	state, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if state.OwnerID != normActor {
		return nil, ErrForbidden
	}

	return s.repo.ListByProject(ctx, projectID)
}

// Create validates target configuration (including SSRF/private-lab policy without
// requiring live TCP reachability), encrypts optional auth_config with AES-256-GCM+AAD,
// persists the target + default 1:1 scope, and writes target.created atomically.
func (s *Service) Create(ctx context.Context, actor ActorContext, rawProjectID string, in CreateInput) (Target, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Target{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return Target{}, ErrValidation
	}

	norm, err := NormalizeCreateInput(in)
	if err != nil {
		return Target{}, err
	}

	rawURL := ""
	if norm.TargetType == TypeWebURL && norm.WebURL != nil {
		rawURL = *norm.WebURL
	} else if norm.TargetType == TypeGitHubRepo && norm.RepoURL != nil {
		rawURL = *norm.RepoURL
	}

	validated, err := s.validateTargetConfig(norm.TargetType, rawURL, norm.IsPrivateLab, norm.PrivateLabEndpoints)
	if err != nil {
		return Target{}, err
	}

	authPlain, err := ValidateAndEncodeAuthConfig(norm.TargetType, norm.AuthConfig)
	if err != nil {
		return Target{}, err
	}
	defer crypto.ZeroBytes(authPlain)

	targetID, err := NewRandomUUIDv4()
	if err != nil {
		return Target{}, err
	}

	var encBytes, encNonce []byte
	if len(authPlain) > 0 {
		encBytes, encNonce, err = s.vault.Encrypt(authPlain, crypto.AADContext{
			Table:     crypto.TableProjectTargets,
			RecordID:  targetID,
			ProjectID: projectID,
		})
		if err != nil {
			return Target{}, fmt.Errorf("encrypt target auth_config: %w", err)
		}
	}

	var canonicalWebURL, canonicalRepoURL *string
	if norm.TargetType == TypeWebURL {
		canonicalWebURL = &validated.Canonical.CanonicalURL
	} else {
		canonicalRepoURL = &validated.Canonical.CanonicalURL
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Target{}, fmt.Errorf("begin create target tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	projState, err := s.repo.LockProjectTx(ctx, tx, projectID)
	if err != nil {
		return Target{}, err
	}
	if projState.OwnerID != actorID {
		return Target{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Target{}, ErrProjectArchived
	}

	dup, err := s.repo.ExistsDuplicateInProjectTx(ctx, tx, projectID, "", norm.Name, norm.TargetType, validated.Canonical.CanonicalURL)
	if err != nil {
		return Target{}, err
	}
	if dup {
		return Target{}, ErrDuplicateTarget
	}

	created, err := s.repo.CreateTx(ctx, tx, CreateParams{
		ID:                  targetID,
		ProjectID:           projectID,
		TargetType:          norm.TargetType,
		Name:                norm.Name,
		WebURL:              canonicalWebURL,
		RepoURL:             canonicalRepoURL,
		DefaultBranch:       norm.DefaultBranch,
		AuthorizationStatus: norm.AuthorizationStatus,
		AuthorizationNote:   norm.AuthorizationNote,
		AuthConfigEncrypted: encBytes,
		AuthConfigNonce:     encNonce,
		IsPrivateLab:        norm.IsPrivateLab,
		PrivateLabEndpoints: validated.Endpoints,
		ValidationStatus:    ValidationValid,
	})
	if err != nil {
		return Target{}, err
	}

	if err := s.repo.CreateDefaultScopeTx(ctx, tx, created.ID, actorID, validated.AllowedHosts, validated.AllowedMethods); err != nil {
		return Target{}, err
	}

	projID := projectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target.created",
		EntityType: "project_targets",
		EntityID:   created.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"target_type":          created.TargetType,
			"name":                 created.Name,
			"is_private_lab":       created.IsPrivateLab,
			"authorization_status": created.AuthorizationStatus,
			"validation_status":    created.ValidationStatus,
			"connectivity_status":  ConnectivityNotChecked,
			"has_auth_config":      created.HasAuthConfig,
		},
	}); err != nil {
		return Target{}, fmt.Errorf("record target.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Target{}, fmt.Errorf("commit create target tx: %w", err)
	}
	return created, nil
}

// Update modifies target fields, re-validates SSRF configuration when URL/endpoints change,
// re-encrypts auth_config when supplied, and logs target.updated atomically.
func (s *Service) Update(ctx context.Context, actor ActorContext, rawTargetID string, in UpdateInput) (UpdateResult, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return UpdateResult{}, ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return UpdateResult{}, ErrValidation
	}

	if in.Name == nil && in.WebURL == nil && in.RepoURL == nil && in.DefaultBranch == nil &&
		in.AuthorizationStatus == nil && in.AuthorizationNote == nil && in.IsPrivateLab == nil &&
		in.PrivateLabEndpoints == nil && in.AuthConfig == nil {
		return UpdateResult{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("begin update target tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	locked, err := s.repo.GetWithOwnerForUpdateTx(ctx, tx, targetID)
	if err != nil {
		return UpdateResult{}, err
	}
	if locked.ProjectOwner != actorID {
		return UpdateResult{}, ErrForbidden
	}
	if locked.ProjectStatus == project.StatusArchived {
		return UpdateResult{}, ErrProjectArchived
	}

	cur := locked.Target
	nextName := cur.Name
	if in.Name != nil {
		nextName, err = NormalizeTargetName(*in.Name)
		if err != nil {
			return UpdateResult{}, err
		}
	}

	nextAuthStatus := cur.AuthorizationStatus
	if in.AuthorizationStatus != nil {
		trimmedStatus := strings.TrimSpace(*in.AuthorizationStatus)
		if !IsValidAuthorizationStatus(trimmedStatus) {
			return UpdateResult{}, ErrValidation
		}
		nextAuthStatus = trimmedStatus
	}

	nextAuthNote := cur.AuthorizationNote
	if in.AuthorizationNote != nil {
		nextAuthNote, err = NormalizeAuthorizationNote(*in.AuthorizationNote)
		if err != nil {
			return UpdateResult{}, err
		}
	}

	nextBranch := cur.DefaultBranch
	if in.DefaultBranch != nil {
		if cur.TargetType != TypeGitHubRepo {
			return UpdateResult{}, ErrValidation
		}
		nextBranch, err = NormalizeDefaultBranch(in.DefaultBranch)
		if err != nil {
			return UpdateResult{}, err
		}
	}

	if cur.TargetType == TypeWebURL && in.RepoURL != nil {
		return UpdateResult{}, ErrValidation
	}
	if cur.TargetType == TypeGitHubRepo && in.WebURL != nil {
		return UpdateResult{}, ErrValidation
	}

	nextPrivateLab := cur.IsPrivateLab
	if in.IsPrivateLab != nil {
		nextPrivateLab = *in.IsPrivateLab
	}
	nextEndpoints := cur.PrivateLabEndpoints
	if in.PrivateLabEndpoints != nil {
		nextEndpoints = append([]ssrf.LabEndpoint(nil), (*in.PrivateLabEndpoints)...)
	}
	if !nextPrivateLab && len(nextEndpoints) > 0 {
		if in.IsPrivateLab != nil && !*in.IsPrivateLab && in.PrivateLabEndpoints == nil {
			nextEndpoints = []ssrf.LabEndpoint{}
		} else {
			return UpdateResult{}, ErrValidation
		}
	}

	rawURL := ""
	if cur.TargetType == TypeWebURL {
		if in.WebURL != nil {
			rawURL = strings.TrimSpace(*in.WebURL)
		} else if cur.WebURL != nil {
			rawURL = *cur.WebURL
		}
	} else {
		if in.RepoURL != nil {
			rawURL = strings.TrimSpace(*in.RepoURL)
		} else if cur.RepoURL != nil {
			rawURL = *cur.RepoURL
		}
	}

	validated, err := s.validateTargetConfig(cur.TargetType, rawURL, nextPrivateLab, nextEndpoints)
	if err != nil {
		return UpdateResult{}, err
	}

	var nextWebURL, nextRepoURL *string
	if cur.TargetType == TypeWebURL {
		nextWebURL = &validated.Canonical.CanonicalURL
	} else {
		nextRepoURL = &validated.Canonical.CanonicalURL
	}

	nextEnc := cur.AuthConfigEncrypted
	nextNonce := cur.AuthConfigNonce
	authConfigRotated := false
	if in.AuthConfig != nil {
		authPlain, err := ValidateAndEncodeAuthConfig(cur.TargetType, in.AuthConfig)
		if err != nil {
			return UpdateResult{}, err
		}
		defer crypto.ZeroBytes(authPlain)
		nextEnc, nextNonce, err = s.vault.Encrypt(authPlain, crypto.AADContext{
			Table:     crypto.TableProjectTargets,
			RecordID:  cur.ID,
			ProjectID: cur.ProjectID,
		})
		if err != nil {
			return UpdateResult{}, fmt.Errorf("encrypt updated target auth_config: %w", err)
		}
		authConfigRotated = true
	}

	dup, err := s.repo.ExistsDuplicateInProjectTx(ctx, tx, cur.ProjectID, cur.ID, nextName, cur.TargetType, validated.Canonical.CanonicalURL)
	if err != nil {
		return UpdateResult{}, err
	}
	if dup {
		return UpdateResult{}, ErrDuplicateTarget
	}

	urlOrLabChanged := (cur.TargetType == TypeWebURL && (cur.WebURL == nil || *cur.WebURL != *nextWebURL)) ||
		(cur.TargetType == TypeGitHubRepo && (cur.RepoURL == nil || *cur.RepoURL != *nextRepoURL)) ||
		cur.IsPrivateLab != nextPrivateLab ||
		!endpointsEqual(cur.PrivateLabEndpoints, validated.Endpoints)

	nextValidationStatus := cur.ValidationStatus
	nextLastValidatedAt := cur.LastValidatedAt
	if urlOrLabChanged {
		// Configuration is structurally valid, while prior connectivity checks no longer apply.
		nextValidationStatus = ValidationValid
		nextLastValidatedAt = nil
	}

	updated, err := s.repo.UpdateTx(ctx, tx, UpdateParams{
		ID:                  cur.ID,
		Name:                nextName,
		WebURL:              nextWebURL,
		RepoURL:             nextRepoURL,
		DefaultBranch:       nextBranch,
		AuthorizationStatus: nextAuthStatus,
		AuthorizationNote:   nextAuthNote,
		AuthConfigEncrypted: nextEnc,
		AuthConfigNonce:     nextNonce,
		IsPrivateLab:        nextPrivateLab,
		PrivateLabEndpoints: validated.Endpoints,
		ValidationStatus:    nextValidationStatus,
		LastValidatedAt:     nextLastValidatedAt,
	})
	if err != nil {
		return UpdateResult{}, err
	}

	if urlOrLabChanged {
		if err := s.repo.UpdateDefaultScopeHostsTx(ctx, tx, updated.ID, actorID, validated.AllowedHosts); err != nil {
			return UpdateResult{}, err
		}
	}

	materialChange := urlOrLabChanged ||
		!stringPtrsEqual(nextBranch, cur.DefaultBranch) ||
		nextAuthStatus != cur.AuthorizationStatus ||
		authConfigRotated

	invalidatedIDs := []string{}
	if materialChange && s.approvalInvalidator != nil {
		invalidated, invErr := s.approvalInvalidator.InvalidateByTargetTx(
			ctx, tx, actorID, actor.ActorIP, updated.ProjectID, updated.ID, "target_material_updated",
		)
		if invErr != nil {
			return UpdateResult{}, fmt.Errorf("invalidate target approvals: %w", invErr)
		}
		if len(invalidated) > 0 {
			invalidatedIDs = invalidated
		}
	}

	parentProjID := updated.ProjectID
	auditMeta := map[string]any{
		"name":                 updated.Name,
		"is_private_lab":       updated.IsPrivateLab,
		"authorization_status": updated.AuthorizationStatus,
		"validation_status":    updated.ValidationStatus,
		"url_or_lab_changed":   urlOrLabChanged,
		"auth_config_updated":  authConfigRotated,
	}
	if len(invalidatedIDs) > 0 {
		auditMeta["invalidated_approval_ids"] = invalidatedIDs
	}
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target.updated",
		EntityType: "project_targets",
		EntityID:   updated.ID,
		ProjectID:  &parentProjID,
		Metadata:   auditMeta,
	}); err != nil {
		return UpdateResult{}, fmt.Errorf("record target.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return UpdateResult{}, fmt.Errorf("commit update target tx: %w", err)
	}

	return UpdateResult{
		Target:                 updated,
		InvalidatedApprovalIDs: invalidatedIDs,
	}, nil
}

// Delete removes an owned target inside an active project and records target.deleted atomically.
func (s *Service) Delete(ctx context.Context, actor ActorContext, rawTargetID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete target tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	locked, err := s.repo.GetWithOwnerForUpdateTx(ctx, tx, targetID)
	if err != nil {
		return err
	}
	if locked.ProjectOwner != actorID {
		return ErrForbidden
	}
	if locked.ProjectStatus == project.StatusArchived {
		return ErrProjectArchived
	}

	// Note: Phase 4 migration 00008 will add execution_jobs 'running' check here returning ErrTargetRunning.
	if err := s.repo.DeleteTx(ctx, tx, locked.Target.ID); err != nil {
		return err
	}

	parentProjID := locked.Target.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target.deleted",
		EntityType: "project_targets",
		EntityID:   locked.Target.ID,
		ProjectID:  &parentProjID,
		Metadata: map[string]any{
			"name":        locked.Target.Name,
			"target_type": locked.Target.TargetType,
		},
	}); err != nil {
		return fmt.Errorf("record target.deleted audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete target tx: %w", err)
	}
	return nil
}

// Validate executes SSRF-guarded Connectivity Validation using SafeHTTPClient against an
// existing owned target, persisting validation_status and recording target.validated atomically.
//
// Per Open Decision #2:
//   - Configuration validation and connectivity validation are separated.
//   - If SSRF/DNS/redirect policy blocks the probe, validation_status becomes 'invalid' and
//     ErrPolicyRejected (422) is returned.
//   - If SSRF configuration is valid but the target cannot be dialed/reached (dial failure or
//     timeout, e.g. lab container offline), validation_status stays 'valid' and details reports
//     connectivity_status = 'unreachable' without claiming 'reachable'.
//   - Only when SafeHTTPClient receives an actual HTTP response does details report 'reachable'.
func (s *Service) Validate(ctx context.Context, actor ActorContext, rawTargetID string) (ValidationResult, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ValidationResult{}, ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return ValidationResult{}, ErrValidation
	}

	// Snapshot target and verify ownership outside any long-lived DB transaction.
	snapshot, err := s.readTargetSnapshot(ctx, targetID)
	if err != nil {
		return ValidationResult{}, err
	}
	if snapshot.ProjectOwner != actorID {
		return ValidationResult{}, ErrForbidden
	}

	cur := snapshot.Target
	if cur.AuthorizationStatus == AuthStatusRevoked {
		return ValidationResult{}, &PolicyRejection{
			ReasonCode: "TARGET_REVOKED",
			Message:    "target testing authorization is revoked",
		}
	}

	rawURL := ""
	isGitHub := cur.TargetType == TypeGitHubRepo
	if isGitHub && cur.RepoURL != nil {
		rawURL = *cur.RepoURL
	} else if !isGitHub && cur.WebURL != nil {
		rawURL = *cur.WebURL
	}

	checkedAt := s.nowFn().UTC()

	// Stage 1: Structural configuration & SSRF/private-lab check.
	validatedCfg, cfgErr := s.validateTargetConfig(cur.TargetType, rawURL, cur.IsPrivateLab, cur.PrivateLabEndpoints)
	if cfgErr != nil {
		if persistErr := s.persistValidationOutcome(ctx, actor, cur, ValidationInvalid, checkedAt, map[string]any{
			"config_status":       ValidationInvalid,
			"connectivity_status": ConnectivityUnreachable,
			"reason_code":         extractPolicyReason(cfgErr),
		}); persistErr != nil {
			return ValidationResult{}, persistErr
		}
		return ValidationResult{}, cfgErr
	}

	// Stage 2: Outbound probe strictly through SafeHTTPClient (IP pinning, DNS guard, redirect check).
	client, err := s.clientFactory(ssrf.ClientConfig{
		Policy:       s.policy,
		Resolver:     s.resolver,
		IsPrivateLab: cur.IsPrivateLab && !isGitHub,
		LabEndpoints: validatedCfg.Endpoints,
	})
	if err != nil {
		return ValidationResult{}, fmt.Errorf("construct safe http client: %w", err)
	}

	probeRes, probeErr := client.ValidateReachable(ctx, validatedCfg.Canonical.CanonicalURL, isGitHub)
	if probeErr == nil {
		details := map[string]any{
			"config_status":       ValidationValid,
			"connectivity_status": ConnectivityReachable,
			"target_type":         cur.TargetType,
			"is_private_lab":      cur.IsPrivateLab,
			"http_status":         probeRes.StatusCode,
			"final_url":           probeRes.FinalURL,
		}
		if persistErr := s.persistValidationOutcome(ctx, actor, cur, ValidationValid, checkedAt, details); persistErr != nil {
			return ValidationResult{}, persistErr
		}
		return ValidationResult{
			TargetID:         cur.ID,
			ValidationStatus: ValidationValid,
			Details:          details,
			CheckedAt:        checkedAt,
		}, nil
	}

	var pe *ssrf.PolicyError
	if errors.As(probeErr, &pe) && (pe.Kind == ssrf.KindDialFailed || pe.Kind == ssrf.KindTimeout) {
		details := map[string]any{
			"config_status":       ValidationValid,
			"connectivity_status": ConnectivityUnreachable,
			"target_type":         cur.TargetType,
			"is_private_lab":      cur.IsPrivateLab,
			"reason_code":         pe.ReasonCode,
			"message":             pe.Message,
		}
		if persistErr := s.persistValidationOutcome(ctx, actor, cur, ValidationValid, checkedAt, details); persistErr != nil {
			return ValidationResult{}, persistErr
		}
		return ValidationResult{
			TargetID:         cur.ID,
			ValidationStatus: ValidationValid,
			Details:          details,
			CheckedAt:        checkedAt,
		}, nil
	}

	// SSRF, DNS, redirect, or forbidden IP/port failure -> persist invalid + return 422.
	reasonCode := extractPolicyReason(probeErr)
	details := map[string]any{
		"config_status":       ValidationInvalid,
		"connectivity_status": ConnectivityUnreachable,
		"target_type":         cur.TargetType,
		"is_private_lab":      cur.IsPrivateLab,
		"reason_code":         reasonCode,
	}
	if persistErr := s.persistValidationOutcome(ctx, actor, cur, ValidationInvalid, checkedAt, details); persistErr != nil {
		return ValidationResult{}, persistErr
	}
	return ValidationResult{}, wrapSSRFPolicyError(probeErr)
}

func (s *Service) readTargetSnapshot(ctx context.Context, targetID string) (WithProjectState, error) {
	return s.repo.GetWithOwner(ctx, targetID)
}

func (s *Service) persistValidationOutcome(
	ctx context.Context,
	actor ActorContext,
	cur Target,
	status string,
	checkedAt time.Time,
	details map[string]any,
) error {
	actorID, _ := project.NormalizeUUID(actor.UserID)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin target validation tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := s.repo.UpdateValidationTx(ctx, tx, cur.ID, status, checkedAt); err != nil {
		return err
	}

	parentProjID := cur.ProjectID
	auditMeta := map[string]any{
		"validation_status": status,
	}
	for k, v := range details {
		auditMeta[k] = v
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target.validated",
		EntityType: "project_targets",
		EntityID:   cur.ID,
		ProjectID:  &parentProjID,
		Metadata:   auditMeta,
	}); err != nil {
		return fmt.Errorf("record target.validated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit target validation tx: %w", err)
	}
	return nil
}

type validatedConfig struct {
	Canonical      ssrf.CanonicalTarget
	Endpoints      []ssrf.LabEndpoint
	AllowedHosts   []string
	AllowedMethods []string
}

func (s *Service) validateTargetConfig(
	targetType string,
	rawURL string,
	isPrivateLab bool,
	endpoints []ssrf.LabEndpoint,
) (validatedConfig, error) {
	switch targetType {
	case TypeWebURL:
		var normEndpoints []ssrf.LabEndpoint
		var err error
		if isPrivateLab {
			normEndpoints, err = s.policy.ValidatePrivateLabEndpoints(endpoints)
			if err != nil {
				return validatedConfig{}, wrapSSRFPolicyError(err)
			}
		} else {
			if len(endpoints) > 0 {
				return validatedConfig{}, ErrValidation
			}
			normEndpoints = []ssrf.LabEndpoint{}
		}

		canon, err := ssrf.ValidateWebsiteURL(rawURL, s.policy, isPrivateLab, normEndpoints)
		if err != nil {
			return validatedConfig{}, wrapSSRFPolicyError(err)
		}

		allowedHost := canon.Host
		if canon.HasExplicitPort {
			allowedHost = net.JoinHostPort(canon.Host, strconv.Itoa(int(canon.Port)))
		}
		return validatedConfig{
			Canonical:      canon,
			Endpoints:      normEndpoints,
			AllowedHosts:   []string{allowedHost},
			AllowedMethods: []string{"GET", "POST"},
		}, nil

	case TypeGitHubRepo:
		if isPrivateLab {
			return validatedConfig{}, &PolicyRejection{
				ReasonCode: "GITHUB_NOT_PRIVATE_LAB",
				Message:    "GitHub repository targets cannot be configured as private lab endpoints",
			}
		}
		if len(endpoints) > 0 {
			return validatedConfig{}, ErrValidation
		}
		canon, err := ssrf.ValidateGitHubRepoURL(rawURL)
		if err != nil {
			return validatedConfig{}, wrapSSRFPolicyError(err)
		}
		return validatedConfig{
			Canonical:      canon,
			Endpoints:      []ssrf.LabEndpoint{},
			AllowedHosts:   []string{"github.com", "api.github.com", "codeload.github.com"},
			AllowedMethods: []string{"GET"},
		}, nil

	default:
		return validatedConfig{}, ErrValidation
	}
}

func wrapSSRFPolicyError(err error) error {
	var pe *ssrf.PolicyError
	if errors.As(err, &pe) {
		return &PolicyRejection{
			ReasonCode: pe.ReasonCode,
			Message:    pe.Message,
		}
	}
	return &PolicyRejection{
		ReasonCode: "SSRF_POLICY_VIOLATION",
		Message:    "target URL violated security policy",
	}
}

func extractPolicyReason(err error) string {
	var pr *PolicyRejection
	if errors.As(err, &pr) && pr.ReasonCode != "" {
		return pr.ReasonCode
	}
	var pe *ssrf.PolicyError
	if errors.As(err, &pe) && pe.ReasonCode != "" {
		return pe.ReasonCode
	}
	return "POLICY_REJECTED"
}

func endpointsEqual(a, b []ssrf.LabEndpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stringPtrsEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
