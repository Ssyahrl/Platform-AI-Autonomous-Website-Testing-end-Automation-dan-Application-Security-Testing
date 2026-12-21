package targetaccount

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// TargetStore provides target and parent project ownership lookups.
type TargetStore interface {
	GetProjectOwnerState(ctx context.Context, projectID string) (target.ProjectOwnerState, error)
	LockProjectTx(ctx context.Context, tx *sql.Tx, projectID string) (target.ProjectOwnerState, error)
	GetWithOwner(ctx context.Context, targetID string) (target.WithProjectState, error)
	GetWithOwnerForUpdateTx(ctx context.Context, tx *sql.Tx, targetID string) (target.WithProjectState, error)
}

// ScopeReader loads target scope settings (used to enforce allow_auto_register).
type ScopeReader interface {
	GetByTargetID(ctx context.Context, targetID string) (scope.Scope, error)
}

// SafeClientFactory builds SSRF-guarded HTTP clients.
type SafeClientFactory func(cfg ssrf.ClientConfig) (*ssrf.SafeHTTPClient, error)

// ServiceOption customizes optional Service dependencies (primarily for testing).
type ServiceOption func(*Service)

// WithResolver overrides the DNS resolver used during connection tests.
func WithResolver(r ssrf.Resolver) ServiceOption {
	return func(s *Service) {
		if r != nil {
			s.resolver = r
		}
	}
}

// WithSafeClientFactory overrides SafeHTTPClient construction for deterministic tests.
func WithSafeClientFactory(f SafeClientFactory) ServiceOption {
	return func(s *Service) {
		if f != nil {
			s.clientFactory = f
		}
	}
}

// DecryptedAccountMaterial holds transient in-memory credentials restricted to an
// authorized project + target execution context. Callers must invoke Wipe() after use.
type DecryptedAccountMaterial struct {
	AccountID   string
	ProjectID   string
	TargetID    string
	Email       string
	Username    *string
	Password    []byte
	ProfileJSON []byte
}

// Wipe zeroes decrypted secret byte buffers in memory.
func (d *DecryptedAccountMaterial) Wipe() {
	if d == nil {
		return
	}
	crypto.ZeroBytes(d.Password)
	crypto.ZeroBytes(d.ProfileJSON)
}

// Service implements target test accounts and sandbox email provider workflows.
type Service struct {
	db            *sql.DB
	repo          *Repository
	targets       TargetStore
	scopes        ScopeReader
	audit         AuditRecorder
	vault         *crypto.Vault
	policy        ssrf.IPPolicy
	resolver      ssrf.Resolver
	clientFactory SafeClientFactory
	nowFn         func() time.Time
}

// NewService constructs a targetaccount Service.
func NewService(
	db *sql.DB,
	repo *Repository,
	targets TargetStore,
	scopes ScopeReader,
	audit AuditRecorder,
	vault *crypto.Vault,
	policy ssrf.IPPolicy,
	opts ...ServiceOption,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("targetaccount: repository must not be nil")
	}
	if targets == nil {
		return nil, errors.New("targetaccount: target store must not be nil")
	}
	if scopes == nil {
		return nil, errors.New("targetaccount: scope reader must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	if vault == nil {
		return nil, ErrNilVault
	}
	if !policy.LabSubnet.IsValid() || !policy.WorkerInternalSubnet.IsValid() {
		return nil, errors.New("targetaccount: invalid SSRF IPPolicy subnets")
	}

	s := &Service{
		db:            db,
		repo:          repo,
		targets:       targets,
		scopes:        scopes,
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

// LookupAccountOwnerID returns the owning user UUID for a target_accounts row.
func (s *Service) LookupAccountOwnerID(ctx context.Context, rawAccountID string) (string, error) {
	accountID, ok := project.NormalizeUUID(rawAccountID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetAccountOwnerID(ctx, accountID)
}

// GetEmailProvider returns the configured test_email_provider for rawProjectID.
func (s *Service) GetEmailProvider(ctx context.Context, actorID, rawProjectID string) (TestEmailProvider, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return TestEmailProvider{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return TestEmailProvider{}, ErrValidation
	}

	projState, err := s.targets.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return TestEmailProvider{}, ErrNotFound
		}
		return TestEmailProvider{}, err
	}
	if projState.OwnerID != normActor {
		return TestEmailProvider{}, ErrForbidden
	}

	return s.repo.GetPrimaryEmailProvider(ctx, projectID)
}

// UpsertEmailProvider creates or updates the project's test_email_provider with Vault encryption.
func (s *Service) UpsertEmailProvider(
	ctx context.Context,
	actor ActorContext,
	rawProjectID string,
	in UpsertEmailProviderInput,
) (TestEmailProvider, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return TestEmailProvider{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return TestEmailProvider{}, ErrValidation
	}

	name, err := NormalizeLabel(in.Name)
	if err != nil {
		return TestEmailProvider{}, err
	}
	kind := strings.TrimSpace(in.ProviderKind)
	if !IsValidEmailProviderKind(kind) {
		return TestEmailProvider{}, ErrValidation
	}

	canonURL, normEndpoints, err := s.validateEmailProviderURL(kind, in.EndpointURL, in.IsPrivateLab, in.PrivateLabEndpoints)
	if err != nil {
		return TestEmailProvider{}, err
	}

	var rawCred string
	hasNewCred := false
	if in.Credential != nil {
		trimmedCred := strings.TrimSpace(*in.Credential)
		if trimmedCred != "" {
			if !utf8.ValidString(trimmedCred) || strings.ContainsRune(trimmedCred, 0) || utf8.RuneCountInString(trimmedCred) > maxCredentialLen {
				return TestEmailProvider{}, ErrValidation
			}
			rawCred = trimmedCred
			hasNewCred = true
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TestEmailProvider{}, fmt.Errorf("begin upsert test_email_provider tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	projState, err := s.targets.LockProjectTx(ctx, tx, projectID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return TestEmailProvider{}, ErrNotFound
		}
		return TestEmailProvider{}, err
	}
	if projState.OwnerID != actorID {
		return TestEmailProvider{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return TestEmailProvider{}, &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "test email provider cannot be modified on an archived project"}
	}

	existing, exists, err := s.repo.GetPrimaryEmailProviderForUpdateTx(ctx, tx, projectID)
	if err != nil {
		return TestEmailProvider{}, err
	}

	providerID := existing.ID
	if !exists {
		providerID, err = NewUUIDv4()
		if err != nil {
			return TestEmailProvider{}, err
		}
	}

	var encCred, nonceCred []byte
	var maskedCred *string
	if in.ClearCredentials {
		encCred = nil
		nonceCred = nil
		maskedCred = nil
	} else if hasNewCred {
		credBuf := []byte(rawCred)
		defer crypto.ZeroBytes(credBuf)
		encCred, nonceCred, err = s.vault.Encrypt(credBuf, crypto.AADContext{
			Table:     crypto.TableTestEmailProviders,
			RecordID:  providerID,
			ProjectID: projectID,
		})
		if err != nil {
			return TestEmailProvider{}, fmt.Errorf("encrypt email provider credential: %w", err)
		}
		m := MaskSecret(rawCred)
		maskedCred = &m
	} else if exists {
		encCred = existing.CredentialsEncrypted
		nonceCred = existing.CredentialsNonce
		maskedCred = existing.CredentialsMasked
	}

	connStatus := ConnNotTested
	var lastLatency *int
	var lastErr *string
	var lastTested *time.Time
	if exists &&
		existing.ProviderKind == kind &&
		existing.EndpointURL == canonURL &&
		existing.IsPrivateLab == in.IsPrivateLab &&
		endpointsEqual(existing.PrivateLabEndpoints, normEndpoints) &&
		!hasNewCred &&
		!in.ClearCredentials {
		connStatus = existing.ConnectionStatus
		lastLatency = existing.LastLatencyMs
		lastErr = existing.LastError
		lastTested = existing.LastTestedAt
	}

	writeParams := EmailProviderWriteParams{
		ID:                   providerID,
		ProjectID:            projectID,
		Name:                 name,
		ProviderKind:         kind,
		EndpointURL:          canonURL,
		CredentialsEncrypted: encCred,
		CredentialsNonce:     nonceCred,
		CredentialsMasked:    maskedCred,
		IsPrivateLab:         in.IsPrivateLab,
		PrivateLabEndpoints:  normEndpoints,
		IsEnabled:            in.IsEnabled,
		ConnectionStatus:     connStatus,
		LastLatencyMs:        lastLatency,
		LastError:            lastErr,
		LastTestedAt:         lastTested,
		CreatedBy:            actorID,
	}

	var saved TestEmailProvider
	eventType := "test_email_provider.created"
	if exists {
		eventType = "test_email_provider.updated"
		saved, err = s.repo.UpdateEmailProviderTx(ctx, tx, writeParams)
	} else {
		saved, err = s.repo.InsertEmailProviderTx(ctx, tx, writeParams)
	}
	if err != nil {
		return TestEmailProvider{}, err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  eventType,
		EntityType: "test_email_providers",
		EntityID:   saved.ID,
		ProjectID:  &projectID,
		Metadata: map[string]any{
			"name":              saved.Name,
			"provider_kind":     saved.ProviderKind,
			"is_private_lab":    saved.IsPrivateLab,
			"is_enabled":        saved.IsEnabled,
			"has_credentials":   saved.HasCredentials,
			"connection_status": saved.ConnectionStatus,
		},
	}); err != nil {
		return TestEmailProvider{}, fmt.Errorf("record %s audit log: %w", eventType, err)
	}

	if err := tx.Commit(); err != nil {
		return TestEmailProvider{}, fmt.Errorf("commit upsert test_email_provider tx: %w", err)
	}
	return saved, nil
}

// TestEmailProviderConnection performs a real SSRF-guarded HTTP check against the project's
// configured sandbox email provider and persists sanitized status/latency results.
func (s *Service) TestEmailProviderConnection(ctx context.Context, actor ActorContext, rawProjectID string) (EmailProviderTestResult, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return EmailProviderTestResult{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return EmailProviderTestResult{}, ErrValidation
	}

	projState, err := s.targets.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return EmailProviderTestResult{}, ErrNotFound
		}
		return EmailProviderTestResult{}, err
	}
	if projState.OwnerID != actorID {
		return EmailProviderTestResult{}, ErrForbidden
	}

	prov, err := s.repo.GetPrimaryEmailProvider(ctx, projectID)
	if err != nil {
		return EmailProviderTestResult{}, err
	}

	var credPlain []byte
	var secretForScrub string
	if prov.HasCredentials {
		credPlain, err = s.vault.Decrypt(prov.CredentialsEncrypted, prov.CredentialsNonce, crypto.AADContext{
			Table:     crypto.TableTestEmailProviders,
			RecordID:  prov.ID,
			ProjectID: prov.ProjectID,
		})
		if err != nil {
			return EmailProviderTestResult{}, fmt.Errorf("decrypt email provider credential: %w", err)
		}
		secretForScrub = string(credPlain)
		defer crypto.ZeroBytes(credPlain)
	}

	probeURL := buildEmailProviderProbeURL(prov.ProviderKind, prov.EndpointURL)
	checkedAt := s.nowFn().UTC()
	start := time.Now()

	status, detail := s.executeEmailProviderProbe(ctx, prov, probeURL, secretForScrub)
	latencyMs := int(time.Since(start).Milliseconds())
	if latencyMs < 0 {
		latencyMs = 0
	}
	sanitizedDetail := SanitizeErrorMessage(detail, secretForScrub)

	var lastErr *string
	if status != ConnConnected && sanitizedDetail != "" {
		lastErr = &sanitizedDetail
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EmailProviderTestResult{}, fmt.Errorf("begin email provider test persist tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := s.repo.UpdateEmailProviderTestStatusTx(ctx, tx, prov.ID, status, latencyMs, lastErr, checkedAt); err != nil {
		return EmailProviderTestResult{}, err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_email_provider.tested",
		EntityType: "test_email_providers",
		EntityID:   prov.ID,
		ProjectID:  &projectID,
		Metadata: map[string]any{
			"provider_kind":     prov.ProviderKind,
			"connection_status": status,
			"latency_ms":        latencyMs,
		},
	}); err != nil {
		return EmailProviderTestResult{}, fmt.Errorf("record test_email_provider.tested audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return EmailProviderTestResult{}, fmt.Errorf("commit email provider test persist tx: %w", err)
	}

	return EmailProviderTestResult{
		ProviderID:       prov.ID,
		ProviderKind:     prov.ProviderKind,
		ConnectionStatus: status,
		Reachable:        status == ConnConnected,
		LatencyMs:        latencyMs,
		Detail:           sanitizedDetail,
		CheckedAt:        checkedAt,
	}, nil
}

// DeleteEmailProvider deletes the project's test_email_provider and unlinks associated target_accounts.
func (s *Service) DeleteEmailProvider(ctx context.Context, actor ActorContext, rawProjectID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete test_email_provider tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	projState, err := s.targets.LockProjectTx(ctx, tx, projectID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if projState.OwnerID != actorID {
		return ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "test email provider cannot be deleted on an archived project"}
	}

	existing, exists, err := s.repo.GetPrimaryEmailProviderForUpdateTx(ctx, tx, projectID)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}

	if _, err := s.repo.DeleteEmailProvidersByProjectTx(ctx, tx, projectID); err != nil {
		return err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_email_provider.deleted",
		EntityType: "test_email_providers",
		EntityID:   existing.ID,
		ProjectID:  &projectID,
		Metadata: map[string]any{
			"name":          existing.Name,
			"provider_kind": existing.ProviderKind,
		},
	}); err != nil {
		return fmt.Errorf("record test_email_provider.deleted audit log: %w", err)
	}

	return tx.Commit()
}

// ListAccounts returns all target_accounts in rawProjectID (optionally filtered by rawTargetID).
func (s *Service) ListAccounts(ctx context.Context, actorID, rawProjectID string, rawTargetID *string) ([]TargetAccount, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return nil, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return nil, ErrValidation
	}

	var normTarget *string
	if rawTargetID != nil && strings.TrimSpace(*rawTargetID) != "" {
		tid, ok := project.NormalizeUUID(*rawTargetID)
		if !ok {
			return nil, ErrValidation
		}
		normTarget = &tid
	}

	projState, err := s.targets.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if projState.OwnerID != normActor {
		return nil, ErrForbidden
	}

	return s.repo.ListAccountsByProject(ctx, projectID, normTarget)
}

// CreateManualAccount encrypts password + optional profile_data into Vault and persists a target_account.
func (s *Service) CreateManualAccount(
	ctx context.Context,
	actor ActorContext,
	rawTargetID string,
	in CreateAccountInput,
) (TargetAccount, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return TargetAccount{}, ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return TargetAccount{}, ErrValidation
	}

	label, err := NormalizeLabel(in.AccountLabel)
	if err != nil {
		return TargetAccount{}, err
	}
	username, err := NormalizeOptionalUsername(in.Username)
	if err != nil {
		return TargetAccount{}, err
	}
	email, err := NormalizeTargetEmail(in.Email)
	if err != nil {
		return TargetAccount{}, err
	}
	if err := ValidateTargetPassword(in.Password); err != nil {
		return TargetAccount{}, err
	}
	profilePlain, err := EncodeOptionalProfileData(in.ProfileData)
	if err != nil {
		return TargetAccount{}, err
	}
	defer crypto.ZeroBytes(profilePlain)

	var emailProviderID *string
	if in.EmailProviderID != nil && strings.TrimSpace(*in.EmailProviderID) != "" {
		pid, ok := project.NormalizeUUID(*in.EmailProviderID)
		if !ok {
			return TargetAccount{}, ErrValidation
		}
		emailProviderID = &pid
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TargetAccount{}, fmt.Errorf("begin create target_account tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	tgtState, err := s.targets.GetWithOwnerForUpdateTx(ctx, tx, targetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return TargetAccount{}, ErrNotFound
		}
		return TargetAccount{}, err
	}
	if tgtState.ProjectOwner != actorID {
		return TargetAccount{}, ErrForbidden
	}
	if tgtState.ProjectStatus == project.StatusArchived {
		return TargetAccount{}, &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "target accounts cannot be created on an archived project"}
	}
	if tgtState.Target.TargetType != target.TypeWebURL {
		return TargetAccount{}, &PolicyRejection{
			ReasonCode: "WEB_TARGET_REQUIRED",
			Message:    "target accounts can only be registered for web_url targets",
		}
	}

	projectID := tgtState.Target.ProjectID
	if emailProviderID != nil {
		sameProj, err := s.repo.EmailProviderExistsInProjectTx(ctx, tx, *emailProviderID, projectID)
		if err != nil {
			return TargetAccount{}, err
		}
		if !sameProj {
			return TargetAccount{}, &PolicyRejection{
				ReasonCode: "EMAIL_PROVIDER_OUTSIDE_PROJECT",
				Message:    "email_provider_id does not belong to the target's project",
			}
		}
	}

	accountID, err := NewUUIDv4()
	if err != nil {
		return TargetAccount{}, err
	}
	aad := crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  accountID,
		ProjectID: projectID,
	}

	pwBuf := []byte(in.Password)
	defer crypto.ZeroBytes(pwBuf)
	pwEnc, pwNonce, err := s.vault.Encrypt(pwBuf, aad)
	if err != nil {
		return TargetAccount{}, fmt.Errorf("encrypt target account password: %w", err)
	}

	var profEnc, profNonce []byte
	if len(profilePlain) > 0 {
		profEnc, profNonce, err = s.vault.Encrypt(profilePlain, aad)
		if err != nil {
			return TargetAccount{}, fmt.Errorf("encrypt target account profile_data: %w", err)
		}
	}

	created, err := s.repo.InsertAccountTx(ctx, tx, AccountWriteParams{
		ID:                   accountID,
		ProjectID:            projectID,
		TargetID:             targetID,
		EmailProviderID:      emailProviderID,
		AccountLabel:         label,
		Username:             username,
		Email:                email,
		PasswordEncrypted:    pwEnc,
		PasswordNonce:        pwNonce,
		ProfileDataEncrypted: profEnc,
		ProfileDataNonce:     profNonce,
		AccountOrigin:        OriginManual,
		RegistrationStatus:   StatusVerified,
		CreatedBy:            actorID,
	})
	if err != nil {
		return TargetAccount{}, err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target_account.created",
		EntityType: "target_accounts",
		EntityID:   created.ID,
		ProjectID:  &projectID,
		Metadata: map[string]any{
			"target_id":           created.TargetID,
			"account_label":       created.AccountLabel,
			"email":               created.Email,
			"account_origin":      created.AccountOrigin,
			"registration_status": created.RegistrationStatus,
			"has_profile_data":    created.HasProfileData,
		},
	}); err != nil {
		return TargetAccount{}, fmt.Errorf("record target_account.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return TargetAccount{}, fmt.Errorf("commit create target_account tx: %w", err)
	}
	return created, nil
}

// UpdateAccount updates metadata and rotates encrypted secrets when supplied (empty password retains existing secret).
func (s *Service) UpdateAccount(
	ctx context.Context,
	actor ActorContext,
	rawAccountID string,
	in UpdateAccountInput,
) (TargetAccount, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return TargetAccount{}, ErrValidation
	}
	accountID, ok := project.NormalizeUUID(rawAccountID)
	if !ok {
		return TargetAccount{}, ErrValidation
	}

	if in.AccountLabel == nil && in.Username == nil && in.Email == nil && in.Password == nil &&
		!in.HasProfileUpdate && !in.ClearProfileData && in.EmailProviderID == nil && !in.ClearProviderID {
		return TargetAccount{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TargetAccount{}, fmt.Errorf("begin update target_account tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	locked, err := s.repo.GetAccountWithOwnerForUpdateTx(ctx, tx, accountID)
	if err != nil {
		return TargetAccount{}, err
	}
	if locked.ProjectOwner != actorID {
		return TargetAccount{}, ErrForbidden
	}
	if locked.ProjectStatus == project.StatusArchived {
		return TargetAccount{}, &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "target accounts cannot be modified on an archived project"}
	}
	if locked.Account.RegistrationStatus == StatusRevoked {
		return TargetAccount{}, &ConflictError{ReasonCode: "ACCOUNT_REVOKED", Message: "revoked target accounts cannot be modified"}
	}

	cur := locked.Account
	nextLabel := cur.AccountLabel
	if in.AccountLabel != nil {
		nextLabel, err = NormalizeLabel(*in.AccountLabel)
		if err != nil {
			return TargetAccount{}, err
		}
	}
	nextUsername := cur.Username
	if in.Username != nil {
		nextUsername, err = NormalizeOptionalUsername(in.Username)
		if err != nil {
			return TargetAccount{}, err
		}
	}
	nextEmail := cur.Email
	if in.Email != nil {
		nextEmail, err = NormalizeTargetEmail(*in.Email)
		if err != nil {
			return TargetAccount{}, err
		}
	}

	nextProviderID := cur.EmailProviderID
	if in.ClearProviderID {
		nextProviderID = nil
	} else if in.EmailProviderID != nil && strings.TrimSpace(*in.EmailProviderID) != "" {
		pid, ok := project.NormalizeUUID(*in.EmailProviderID)
		if !ok {
			return TargetAccount{}, ErrValidation
		}
		sameProj, err := s.repo.EmailProviderExistsInProjectTx(ctx, tx, pid, cur.ProjectID)
		if err != nil {
			return TargetAccount{}, err
		}
		if !sameProj {
			return TargetAccount{}, &PolicyRejection{
				ReasonCode: "EMAIL_PROVIDER_OUTSIDE_PROJECT",
				Message:    "email_provider_id does not belong to the account's project",
			}
		}
		nextProviderID = &pid
	}

	aad := crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  cur.ID,
		ProjectID: cur.ProjectID,
	}

	nextPwEnc := cur.PasswordEncrypted
	nextPwNonce := cur.PasswordNonce
	passwordRotated := false
	if in.Password != nil && *in.Password != "" {
		if err := ValidateTargetPassword(*in.Password); err != nil {
			return TargetAccount{}, err
		}
		pwBuf := []byte(*in.Password)
		defer crypto.ZeroBytes(pwBuf)
		nextPwEnc, nextPwNonce, err = s.vault.Encrypt(pwBuf, aad)
		if err != nil {
			return TargetAccount{}, fmt.Errorf("encrypt rotated target password: %w", err)
		}
		passwordRotated = true
	}

	nextProfEnc := cur.ProfileDataEncrypted
	nextProfNonce := cur.ProfileDataNonce
	if in.ClearProfileData {
		nextProfEnc = nil
		nextProfNonce = nil
	} else if in.HasProfileUpdate {
		profPlain, err := EncodeOptionalProfileData(in.ProfileData)
		if err != nil {
			return TargetAccount{}, err
		}
		defer crypto.ZeroBytes(profPlain)
		if len(profPlain) == 0 {
			nextProfEnc = nil
			nextProfNonce = nil
		} else {
			nextProfEnc, nextProfNonce, err = s.vault.Encrypt(profPlain, aad)
			if err != nil {
				return TargetAccount{}, fmt.Errorf("encrypt updated profile_data: %w", err)
			}
		}
	}

	updated, err := s.repo.UpdateAccountTx(ctx, tx, AccountWriteParams{
		ID:                   cur.ID,
		ProjectID:            cur.ProjectID,
		TargetID:             cur.TargetID,
		EmailProviderID:      nextProviderID,
		AccountLabel:         nextLabel,
		Username:             nextUsername,
		Email:                nextEmail,
		PasswordEncrypted:    nextPwEnc,
		PasswordNonce:        nextPwNonce,
		ProfileDataEncrypted: nextProfEnc,
		ProfileDataNonce:     nextProfNonce,
	})
	if err != nil {
		return TargetAccount{}, err
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target_account.updated",
		EntityType: "target_accounts",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"target_id":        updated.TargetID,
			"account_label":    updated.AccountLabel,
			"email":            updated.Email,
			"password_rotated": passwordRotated,
			"has_profile_data": updated.HasProfileData,
		},
	}); err != nil {
		return TargetAccount{}, fmt.Errorf("record target_account.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return TargetAccount{}, fmt.Errorf("commit update target_account tx: %w", err)
	}
	return updated, nil
}

// DecryptForAuthorizedTarget retrieves decrypted credentials strictly when caller owns
// the project and BOTH projectID and targetID match the account's exact scope binding.
func (s *Service) DecryptForAuthorizedTarget(
	ctx context.Context,
	actorID string,
	rawProjectID string,
	rawTargetID string,
	rawAccountID string,
) (*DecryptedAccountMaterial, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return nil, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return nil, ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return nil, ErrValidation
	}
	accountID, ok := project.NormalizeUUID(rawAccountID)
	if !ok {
		return nil, ErrValidation
	}

	state, err := s.repo.GetAccountWithOwner(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if state.ProjectOwner != normActor {
		return nil, ErrForbidden
	}
	if state.Account.ProjectID != projectID || state.Account.TargetID != targetID {
		return nil, &PolicyRejection{
			ReasonCode: "CREDENTIAL_SCOPE_MISMATCH",
			Message:    "target account credentials cannot be used outside their authorized project and target",
		}
	}
	if state.Account.RegistrationStatus == StatusRevoked {
		return nil, &PolicyRejection{
			ReasonCode: "ACCOUNT_REVOKED",
			Message:    "revoked target account credentials cannot be decrypted for execution",
		}
	}

	aad := crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  state.Account.ID,
		ProjectID: state.Account.ProjectID,
	}
	pwPlain, err := s.vault.Decrypt(state.Account.PasswordEncrypted, state.Account.PasswordNonce, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt account password: %w", err)
	}

	var profPlain []byte
	if state.Account.HasProfileData {
		profPlain, err = s.vault.Decrypt(state.Account.ProfileDataEncrypted, state.Account.ProfileDataNonce, aad)
		if err != nil {
			crypto.ZeroBytes(pwPlain)
			return nil, fmt.Errorf("decrypt account profile_data: %w", err)
		}
	}

	return &DecryptedAccountMaterial{
		AccountID:   state.Account.ID,
		ProjectID:   state.Account.ProjectID,
		TargetID:    state.Account.TargetID,
		Email:       state.Account.Email,
		Username:    state.Account.Username,
		Password:    pwPlain,
		ProfileJSON: profPlain,
	}, nil
}

// TestAccount verifies Vault AAD decryption integrity and executes a safe read-only
// SSRF-guarded reachability check against the bound target without sending unapproved login mutations.
func (s *Service) TestAccount(ctx context.Context, actor ActorContext, rawAccountID string) (AccountTestResult, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return AccountTestResult{}, ErrValidation
	}
	accountID, ok := project.NormalizeUUID(rawAccountID)
	if !ok {
		return AccountTestResult{}, ErrValidation
	}

	state, err := s.repo.GetAccountWithOwner(ctx, accountID)
	if err != nil {
		return AccountTestResult{}, err
	}
	if state.ProjectOwner != actorID {
		return AccountTestResult{}, ErrForbidden
	}

	tgtState, err := s.targets.GetWithOwner(ctx, state.Account.TargetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return AccountTestResult{}, ErrNotFound
		}
		return AccountTestResult{}, err
	}
	if tgtState.Target.AuthorizationStatus != target.AuthStatusDeclaredAuthorized {
		return AccountTestResult{}, &PolicyRejection{
			ReasonCode: "TARGET_NOT_DECLARED_AUTHORIZED",
			Message:    "target must have authorization_status='declared_authorized' before testing account reachability",
		}
	}
	if tgtState.Target.TargetType != target.TypeWebURL || tgtState.Target.WebURL == nil {
		return AccountTestResult{}, &PolicyRejection{
			ReasonCode: "WEB_TARGET_REQUIRED",
			Message:    "target account test requires a web_url target",
		}
	}

	mat, err := s.DecryptForAuthorizedTarget(ctx, actorID, state.Account.ProjectID, state.Account.TargetID, state.Account.ID)
	if err != nil {
		return AccountTestResult{}, err
	}
	secretForScrub := string(mat.Password)
	mat.Wipe()

	client, err := s.clientFactory(ssrf.ClientConfig{
		Policy:       s.policy,
		Resolver:     s.resolver,
		IsPrivateLab: tgtState.Target.IsPrivateLab,
		LabEndpoints: tgtState.Target.PrivateLabEndpoints,
	})
	if err != nil {
		return AccountTestResult{}, fmt.Errorf("construct safe client: %w", err)
	}

	checkedAt := s.nowFn().UTC()
	start := time.Now()
	probeRes, probeErr := client.ValidateReachable(ctx, *tgtState.Target.WebURL, false)
	latencyMs := int(time.Since(start).Milliseconds())
	if latencyMs < 0 {
		latencyMs = 0
	}

	reachable := probeErr == nil
	detail := ""
	if probeErr == nil {
		detail = fmt.Sprintf("Vault AAD verified; target HTTP %d reachable (authenticated login requires approved Playwright execution)", probeRes.StatusCode)
	} else {
		var pe *ssrf.PolicyError
		if errors.As(probeErr, &pe) && pe.Kind != ssrf.KindDialFailed && pe.Kind != ssrf.KindTimeout {
			return AccountTestResult{}, &PolicyRejection{
				ReasonCode: pe.ReasonCode,
				Message:    SanitizeErrorMessage(pe.Message, secretForScrub),
			}
		}
		detail = SanitizeErrorMessage("Vault AAD verified; target unreachable: "+probeErr.Error(), secretForScrub)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountTestResult{}, fmt.Errorf("begin target_account.tested audit tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	projID := state.Account.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target_account.tested",
		EntityType: "target_accounts",
		EntityID:   state.Account.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"target_id":        state.Account.TargetID,
			"vault_integrity":  true,
			"target_reachable": reachable,
			"latency_ms":       latencyMs,
		},
	}); err != nil {
		return AccountTestResult{}, fmt.Errorf("record target_account.tested audit log: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AccountTestResult{}, fmt.Errorf("commit target_account.tested tx: %w", err)
	}

	return AccountTestResult{
		AccountID:       state.Account.ID,
		TargetID:        state.Account.TargetID,
		VaultIntegrity:  true,
		TargetReachable: reachable,
		LatencyMs:       latencyMs,
		Detail:          detail,
		CheckedAt:       checkedAt,
	}, nil
}

// RevokeAccount marks a target account as revoked so it cannot be decrypted for execution.
func (s *Service) RevokeAccount(ctx context.Context, actor ActorContext, rawAccountID string) (TargetAccount, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return TargetAccount{}, ErrValidation
	}
	accountID, ok := project.NormalizeUUID(rawAccountID)
	if !ok {
		return TargetAccount{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TargetAccount{}, fmt.Errorf("begin revoke target_account tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	locked, err := s.repo.GetAccountWithOwnerForUpdateTx(ctx, tx, accountID)
	if err != nil {
		return TargetAccount{}, err
	}
	if locked.ProjectOwner != actorID {
		return TargetAccount{}, ErrForbidden
	}
	if locked.ProjectStatus == project.StatusArchived {
		return TargetAccount{}, &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "target accounts cannot be revoked on an archived project"}
	}
	if locked.Account.RegistrationStatus == StatusRevoked {
		return locked.Account, nil
	}

	revoked, err := s.repo.RevokeAccountTx(ctx, tx, locked.Account.ID)
	if err != nil {
		return TargetAccount{}, err
	}

	projID := revoked.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target_account.revoked",
		EntityType: "target_accounts",
		EntityID:   revoked.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"target_id":     revoked.TargetID,
			"account_label": revoked.AccountLabel,
		},
	}); err != nil {
		return TargetAccount{}, fmt.Errorf("record target_account.revoked audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return TargetAccount{}, fmt.Errorf("commit revoke target_account tx: %w", err)
	}
	return revoked, nil
}

// DeleteAccount deletes an owned target_accounts row and writes target_account.deleted atomically.
func (s *Service) DeleteAccount(ctx context.Context, actor ActorContext, rawAccountID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	accountID, ok := project.NormalizeUUID(rawAccountID)
	if !ok {
		return ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete target_account tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	locked, err := s.repo.GetAccountWithOwnerForUpdateTx(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if locked.ProjectOwner != actorID {
		return ErrForbidden
	}
	if locked.ProjectStatus == project.StatusArchived {
		return &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "target accounts cannot be deleted on an archived project"}
	}

	if err := s.repo.DeleteAccountTx(ctx, tx, locked.Account.ID); err != nil {
		return err
	}

	projID := locked.Account.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "target_account.deleted",
		EntityType: "target_accounts",
		EntityID:   locked.Account.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"target_id":     locked.Account.TargetID,
			"account_label": locked.Account.AccountLabel,
			"email":         locked.Account.Email,
		},
	}); err != nil {
		return fmt.Errorf("record target_account.deleted audit log: %w", err)
	}

	return tx.Commit()
}

// RequestAutoRegister enforces ADR-014 target_scopes.allow_auto_register and authorization
// guardrails, refusing direct execution until the Phase 4 Approval Engine exists.
func (s *Service) RequestAutoRegister(ctx context.Context, actor ActorContext, rawTargetID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	targetID, ok := project.NormalizeUUID(rawTargetID)
	if !ok {
		return ErrValidation
	}

	tgtState, err := s.targets.GetWithOwner(ctx, targetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if tgtState.ProjectOwner != actorID {
		return ErrForbidden
	}
	if tgtState.ProjectStatus == project.StatusArchived {
		return &ConflictError{ReasonCode: "PROJECT_ARCHIVED", Message: "auto-registration cannot be requested on an archived project"}
	}
	if tgtState.Target.TargetType != target.TypeWebURL {
		return &PolicyRejection{
			ReasonCode: "WEB_TARGET_REQUIRED",
			Message:    "autonomous test account registration is only supported for web_url targets",
		}
	}
	if tgtState.Target.AuthorizationStatus != target.AuthStatusDeclaredAuthorized {
		return &PolicyRejection{
			ReasonCode: "TARGET_NOT_DECLARED_AUTHORIZED",
			Message:    "target must be declared_authorized before requesting auto-registration",
		}
	}

	scp, err := s.scopes.GetByTargetID(ctx, targetID)
	if err != nil {
		if errors.Is(err, scope.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if !scp.AllowAutoRegister {
		return &PolicyRejection{
			ReasonCode: "AUTO_REGISTER_DISABLED",
			Message:    "target_scopes.allow_auto_register must be explicitly enabled before requesting autonomous account registration",
		}
	}

	return &ConflictError{
		ReasonCode: "APPROVAL_ENGINE_REQUIRED",
		Message:    "scope guardrail passed; autonomous Playwright registration plan queuing requires Phase 4 test_plans and approvals",
	}
}

func (s *Service) validateEmailProviderURL(
	kind string,
	rawURL string,
	isPrivateLab bool,
	endpoints []ssrf.LabEndpoint,
) (string, []ssrf.LabEndpoint, error) {
	var normEndpoints []ssrf.LabEndpoint
	var err error
	if isPrivateLab {
		normEndpoints, err = s.policy.ValidatePrivateLabEndpoints(endpoints)
		if err != nil {
			return "", nil, wrapSSRFError(err)
		}
	} else {
		if len(endpoints) > 0 {
			return "", nil, ErrValidation
		}
		normEndpoints = []ssrf.LabEndpoint{}
	}

	canon, err := ssrf.ValidateWebsiteURL(strings.TrimSpace(rawURL), s.policy, isPrivateLab, normEndpoints)
	if err != nil {
		return "", nil, wrapSSRFError(err)
	}
	if !isPrivateLab && kind == ProviderSandboxWebhook && canon.Scheme != "https" {
		return "", nil, &PolicyRejection{
			ReasonCode: "HTTPS_REQUIRED_FOR_PUBLIC_WEBHOOK",
			Message:    "public sandbox_webhook endpoints must use https",
		}
	}
	return canon.CanonicalURL, normEndpoints, nil
}

func (s *Service) executeEmailProviderProbe(
	ctx context.Context,
	prov TestEmailProvider,
	probeURL string,
	credential string,
) (status string, detail string) {
	canon, err := ssrf.ValidateWebsiteURL(probeURL, s.policy, prov.IsPrivateLab, prov.PrivateLabEndpoints)
	if err != nil {
		return ConnInvalid, err.Error()
	}

	if _, err := ssrf.ResolveAndValidateHost(
		ctx,
		s.resolver,
		s.policy,
		canon.Host,
		canon.Port,
		prov.IsPrivateLab,
		prov.PrivateLabEndpoints,
	); err != nil {
		var pe *ssrf.PolicyError
		if errors.As(err, &pe) && pe.Kind == ssrf.KindTimeout {
			return ConnTimeout, pe.Message
		}
		return ConnInvalid, err.Error()
	}

	client, err := s.clientFactory(ssrf.ClientConfig{
		Policy:       s.policy,
		Resolver:     s.resolver,
		IsPrivateLab: prov.IsPrivateLab,
		LabEndpoints: prov.PrivateLabEndpoints,
	})
	if err != nil {
		return ConnUnavailable, "failed to initialize safe HTTP client"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, canon.CanonicalURL, nil)
	if err != nil {
		return ConnInvalid, "failed to build probe request"
	}
	req.Header.Set("User-Agent", "SENTRIQ-EmailProviderValidator/1.0")
	req.Header.Set("Accept", "application/json")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}

	resp, err := client.HTTPClient.Do(req)
	if err != nil {
		var pe *ssrf.PolicyError
		if errors.As(err, &pe) {
			switch pe.Kind {
			case ssrf.KindTimeout:
				return ConnTimeout, pe.Message
			case ssrf.KindForbiddenIP, ssrf.KindForbiddenPort, ssrf.KindRedirectBlocked, ssrf.KindPrivateLabPolicy:
				return ConnInvalid, pe.Message
			}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return ConnTimeout, "connection test timed out"
		}
		return ConnUnavailable, err.Error()
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, client.MaxResponseBytes))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ConnAuthFailed, fmt.Sprintf("provider rejected authentication (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ConnUnavailable, fmt.Sprintf("provider returned HTTP %d", resp.StatusCode)
	}

	if prov.ProviderKind == ProviderMailpit || prov.ProviderKind == ProviderMailhog {
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 || !json.Valid(trimmed) {
			return ConnUnavailable, fmt.Sprintf("%s API returned non-JSON payload on probe endpoint", prov.ProviderKind)
		}
	}

	return ConnConnected, fmt.Sprintf("%s sandbox verified (HTTP %d)", prov.ProviderKind, resp.StatusCode)
}

func buildEmailProviderProbeURL(kind, baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	switch kind {
	case ProviderMailpit:
		if strings.HasSuffix(trimmed, "/api/v1/info") {
			return trimmed
		}
		return trimmed + "/api/v1/info"
	case ProviderMailhog:
		if strings.Contains(trimmed, "/api/v2/messages") {
			return trimmed
		}
		return trimmed + "/api/v2/messages?limit=1"
	default:
		return strings.TrimSpace(baseURL)
	}
}

func wrapSSRFError(err error) error {
	var pe *ssrf.PolicyError
	if errors.As(err, &pe) {
		return &PolicyRejection{
			ReasonCode: pe.ReasonCode,
			Message:    pe.Message,
		}
	}
	return &PolicyRejection{
		ReasonCode: "SSRF_POLICY_VIOLATION",
		Message:    "endpoint violated SSRF security policy",
	}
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
