package githubconn

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// ServiceOption configures optional Service behavior (e.g. client config for tests or proxy).
type ServiceOption func(*Service)

// WithClientConfig configures the GitHub REST client settings used by Service.
func WithClientConfig(cfg ClientConfig) ServiceOption {
	return func(s *Service) {
		s.clientCfg = cfg
	}
}

// Service implements E10-T01 GitHub connection lifecycle, Vault encryption,
// read-only repository discovery/preview, and project target association.
type Service struct {
	db        *sql.DB
	repo      *Repository
	vault     *crypto.Vault
	audit     *auditlog.Service
	clientCfg ClientConfig
}

// NewService constructs a githubconn.Service.
func NewService(db *sql.DB, repo *Repository, vault *crypto.Vault, audit *auditlog.Service, opts ...ServiceOption) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("githubconn: repository must not be nil")
	}
	if vault == nil {
		return nil, ErrNilVault
	}
	if audit == nil {
		return nil, ErrNilAudit
	}
	s := &Service{
		db:    db,
		repo:  repo,
		vault: vault,
		audit: audit,
		clientCfg: ClientConfig{
			APIBaseURL: DefaultAPIBaseURL,
			Timeout:    DefaultRequestTimeout,
			MaxRetries: DefaultMaxRetries,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if strings.TrimSpace(s.clientCfg.APIBaseURL) == "" {
		s.clientCfg.APIBaseURL = DefaultAPIBaseURL
	}
	return s, nil
}

// LookupConnectionOwner resolves user_id owning connectionID for middleware ownership checks.
func (s *Service) LookupConnectionOwner(ctx context.Context, connID string) (string, bool, error) {
	normID, ok := project.NormalizeUUID(connID)
	if !ok {
		return "", false, nil
	}
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT user_id::text FROM github_connections WHERE id = $1::uuid`, normID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return owner, true, nil
}

// ListConnections returns sanitized connections owned by actorUserID.
func (s *Service) ListConnections(ctx context.Context, actorUserID string) ([]Connection, error) {
	uid, ok := project.NormalizeUUID(actorUserID)
	if !ok {
		return nil, ErrValidation
	}
	return s.repo.ListByUser(ctx, uid)
}

// GetConnection returns a single sanitized connection strictly owned by actorUserID.
func (s *Service) GetConnection(ctx context.Context, actorUserID, connID string) (Connection, error) {
	c, err := s.loadOwnedConnection(ctx, actorUserID, connID)
	if err != nil {
		return Connection{}, err
	}
	c.CredentialEncrypted = nil
	c.CredentialNonce = nil
	return c, nil
}

// CreateConnection validates the GitHub credential read-only BEFORE storing it encrypted in Vault.
func (s *Service) CreateConnection(ctx context.Context, actor ActorContext, in CreateConnectionInput) (Connection, error) {
	uid, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Connection{}, ErrValidation
	}
	label, err := NormalizeLabel(in.Label)
	if err != nil {
		return Connection{}, err
	}
	cred, err := ValidateCredentialInput(in)
	if err != nil {
		return Connection{}, err
	}

	client, err := NewClient(s.clientCfg)
	if err != nil {
		return Connection{}, err
	}
	identity, vErr := client.VerifyCredential(ctx, cred)
	if vErr != nil {
		// Record secret-free audit failure for observability without persisting bad credential.
		_ = s.recordAuditBestEffort(ctx, actor, nil, "github_connection.validation_failed", uid, map[string]any{
			"auth_type":  cred.AuthType,
			"label":      label,
			"error_code": extractErrorCode(vErr),
		})
		return Connection{}, vErr
	}

	connID, err := newUUIDv4()
	if err != nil {
		return Connection{}, err
	}
	plainJSON, err := json.Marshal(cred)
	if err != nil {
		return Connection{}, err
	}
	defer crypto.ZeroBytes(plainJSON)

	enc, nonce, err := s.vault.Encrypt(plainJSON, crypto.AADContext{
		Table:     crypto.TableGitHubConnections,
		RecordID:  connID,
		ProjectID: crypto.GlobalProjectScopeID,
	})
	if err != nil {
		return Connection{}, fmt.Errorf("encrypt github credential: %w", err)
	}

	fpSource := cred.Token
	if cred.AuthType == AuthTypeGitHubAppInstallation {
		fpSource = fmt.Sprintf("app:%d:inst:%d:%s", cred.AppID, cred.InstallationID, cred.PrivateKeyPEM)
	}
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Connection{}, err
	}
	defer func() { _ = tx.Rollback() }()

	created, err := s.repo.InsertTx(ctx, tx, Connection{
		ID:                  connID,
		UserID:              uid,
		AuthType:            cred.AuthType,
		Label:               label,
		APIBaseURL:          strings.TrimRight(s.clientCfg.APIBaseURL, "/"),
		GitHubAccountLogin:  identity.Login,
		GitHubAccountID:     identity.AccountID,
		GitHubAccountType:   identity.AccountType,
		InstallationID:      in.InstallationID,
		AppID:               in.AppID,
		CredentialEncrypted: enc,
		CredentialNonce:     nonce,
		TokenFingerprint:    FingerprintSecret(fpSource),
		GrantedScopes:       identity.GrantedScopes,
		PermissionWarning:   identity.PermissionWarning,
		ReadOnlyEnforced:    true,
		Status:              StatusActive,
		LastValidatedAt:     &now,
		RateLimitRemaining:  identity.RateLimit.Remaining,
		RateLimitResetAt:    identity.RateLimit.ResetAt,
	})
	if err != nil {
		return Connection{}, err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &uid,
		ActorIP:    actor.ActorIP,
		EventType:  "github_connection.created",
		EntityType: "github_connections",
		EntityID:   created.ID,
		Metadata: map[string]any{
			"auth_type":            created.AuthType,
			"label":                created.Label,
			"github_account_login": created.GitHubAccountLogin,
			"token_fingerprint":    created.TokenFingerprint,
			"read_only_enforced":   true,
			"granted_scopes":       created.GrantedScopes,
			"has_warning":          created.PermissionWarning != "",
		},
	}); err != nil {
		return Connection{}, err
	}

	if err := tx.Commit(); err != nil {
		return Connection{}, err
	}
	return created, nil
}

// ValidateConnection re-checks a stored Vault credential live against GitHub API and updates status.
func (s *Service) ValidateConnection(ctx context.Context, actor ActorContext, connID string) (Connection, error) {
	c, cred, err := s.loadAndDecryptForValidation(ctx, actor.UserID, connID)
	if err != nil {
		return Connection{}, err
	}
	defer zeroCredential(&cred)

	client, err := s.clientForConnection(c)
	if err != nil {
		return Connection{}, err
	}
	checkedAt := time.Now().UTC()
	identity, vErr := client.VerifyCredential(ctx, cred)

	tx, bErr := s.db.BeginTx(ctx, nil)
	if bErr != nil {
		return Connection{}, bErr
	}
	defer func() { _ = tx.Rollback() }()

	var updated Connection
	eventType := "github_connection.validated"
	meta := map[string]any{
		"auth_type": c.AuthType,
		"label":     c.Label,
	}
	if vErr != nil {
		code := extractErrorCode(vErr)
		nextStatus := StatusInvalid
		if code == ErrCodeRateLimited || code == ErrCodeTimeout || code == ErrCodeUpstreamError {
			// Transient upstream failures keep connection active so QA can retry after reset.
			nextStatus = StatusActive
		}
		updated, err = s.repo.UpdateValidationTx(ctx, tx, c.ID, c.UserID, nextStatus, &code, nil, identity.RateLimit, checkedAt)
		if err != nil {
			return Connection{}, err
		}
		eventType = "github_connection.validation_failed"
		meta["error_code"] = code
		meta["status"] = nextStatus
	} else {
		updated, err = s.repo.UpdateValidationTx(ctx, tx, c.ID, c.UserID, StatusActive, nil, &identity, identity.RateLimit, checkedAt)
		if err != nil {
			return Connection{}, err
		}
		meta["status"] = StatusActive
		meta["github_account_login"] = updated.GitHubAccountLogin
		meta["granted_scopes"] = updated.GrantedScopes
	}

	uid := c.UserID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &uid,
		ActorIP:    actor.ActorIP,
		EventType:  eventType,
		EntityType: "github_connections",
		EntityID:   c.ID,
		Metadata:   meta,
	}); err != nil {
		return Connection{}, err
	}
	if err := tx.Commit(); err != nil {
		return Connection{}, err
	}
	if vErr != nil {
		return updated, vErr
	}
	return updated, nil
}

// DisconnectConnection wipes the encrypted credential from PostgreSQL and marks status disconnected/revoked.
func (s *Service) DisconnectConnection(ctx context.Context, actor ActorContext, connID, mode string) (Connection, error) {
	c, err := s.loadOwnedConnection(ctx, actor.UserID, connID)
	if err != nil {
		return Connection{}, err
	}
	nextStatus := StatusDisconnected
	eventType := "github_connection.disconnected"
	if strings.EqualFold(strings.TrimSpace(mode), StatusRevoked) {
		nextStatus = StatusRevoked
		eventType = "github_connection.revoked"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Connection{}, err
	}
	defer func() { _ = tx.Rollback() }()

	updated, err := s.repo.DisconnectTx(ctx, tx, c.ID, c.UserID, nextStatus, time.Now().UTC())
	if err != nil {
		return Connection{}, err
	}
	// Mark any linked github_repo targets as pending validation so stale authorization isn't assumed.
	_, _ = tx.ExecContext(ctx, `
		UPDATE project_targets
		   SET validation_status = 'pending', updated_at = NOW()
		 WHERE github_connection_id = $1::uuid`, c.ID)

	uid := c.UserID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &uid,
		ActorIP:    actor.ActorIP,
		EventType:  eventType,
		EntityType: "github_connections",
		EntityID:   c.ID,
		Metadata: map[string]any{
			"auth_type":          c.AuthType,
			"label":              c.Label,
			"status":             updated.Status,
			"credential_wiped":   true,
			"read_only_enforced": true,
		},
	}); err != nil {
		return Connection{}, err
	}
	if err := tx.Commit(); err != nil {
		return Connection{}, err
	}
	return updated, nil
}

// ListRepositories lists repositories visible to an active owned GitHub connection.
func (s *Service) ListRepositories(ctx context.Context, actorUserID, connID string, page, perPage int, visibility, search string) (RepositoryListResult, error) {
	c, cred, err := s.loadAndDecryptActive(ctx, actorUserID, connID)
	if err != nil {
		return RepositoryListResult{}, err
	}
	defer zeroCredential(&cred)
	client, err := s.clientForConnection(c)
	if err != nil {
		return RepositoryListResult{}, err
	}
	return client.ListRepositories(ctx, cred, page, perPage, visibility, search)
}

// GetRepositoryMetadata fetches read-only repository metadata for an owned active connection.
func (s *Service) GetRepositoryMetadata(ctx context.Context, actorUserID, connID, owner, repo string) (RepositorySummary, RateLimitInfo, error) {
	c, cred, err := s.loadAndDecryptActive(ctx, actorUserID, connID)
	if err != nil {
		return RepositorySummary{}, RateLimitInfo{}, err
	}
	defer zeroCredential(&cred)
	client, err := s.clientForConnection(c)
	if err != nil {
		return RepositorySummary{}, RateLimitInfo{}, err
	}
	return client.GetRepository(ctx, cred, owner, repo)
}

// GetRepositoryTree fetches bounded read-only file tree entries.
func (s *Service) GetRepositoryTree(ctx context.Context, actorUserID, connID, owner, repo, ref string, recursive bool, maxEntries int) (TreeResult, error) {
	c, cred, err := s.loadAndDecryptActive(ctx, actorUserID, connID)
	if err != nil {
		return TreeResult{}, err
	}
	defer zeroCredential(&cred)
	client, err := s.clientForConnection(c)
	if err != nil {
		return TreeResult{}, err
	}
	return client.GetRepositoryTree(ctx, cred, owner, repo, ref, recursive, maxEntries)
}

// GetRepositoryFileContent fetches a bounded, secret-redacted read-only file preview.
func (s *Service) GetRepositoryFileContent(ctx context.Context, actorUserID, connID, owner, repo, filePath, ref string) (ContentResult, error) {
	c, cred, err := s.loadAndDecryptActive(ctx, actorUserID, connID)
	if err != nil {
		return ContentResult{}, err
	}
	defer zeroCredential(&cred)
	client, err := s.clientForConnection(c)
	if err != nil {
		return ContentResult{}, err
	}
	return client.GetFileContent(ctx, cred, owner, repo, filePath, ref)
}

// AssociateRepository validates caller ownership of both projectId and connectionId,
// verifies live read access (requiring explicit confirmation for private repos),
// creates or links a github_repo project_target + read-only target_scope, and emits audit log.
func (s *Service) AssociateRepository(ctx context.Context, actor ActorContext, projectID string, in AssociateRepoInput) (AssociatedRepo, error) {
	uid, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return AssociatedRepo{}, ErrValidation
	}
	pid, ok := project.NormalizeUUID(projectID)
	if !ok {
		return AssociatedRepo{}, ErrValidation
	}
	owner, repo, err := ValidateRepoOwnerAndName(in.Owner, in.Repo)
	if err != nil {
		return AssociatedRepo{}, err
	}

	// Verify caller owns the project and it is active.
	var projOwner, projStatus string
	if qErr := s.db.QueryRowContext(ctx, `SELECT created_by::text, status FROM projects WHERE id = $1::uuid`, pid).Scan(&projOwner, &projStatus); qErr != nil {
		if errors.Is(qErr, sql.ErrNoRows) {
			return AssociatedRepo{}, ErrNotFound
		}
		return AssociatedRepo{}, qErr
	}
	if projOwner != uid {
		return AssociatedRepo{}, ErrForbidden
	}
	if projStatus == project.StatusArchived {
		return AssociatedRepo{}, fmt.Errorf("%w: archived project cannot be modified", ErrConflict)
	}

	// Verify caller owns the active GitHub connection.
	conn, cred, err := s.loadAndDecryptActive(ctx, uid, in.ConnectionID)
	if err != nil {
		return AssociatedRepo{}, err
	}
	defer zeroCredential(&cred)

	client, err := s.clientForConnection(conn)
	if err != nil {
		return AssociatedRepo{}, err
	}
	repoMeta, _, err := client.GetRepository(ctx, cred, owner, repo)
	if err != nil {
		return AssociatedRepo{}, err
	}
	if repoMeta.Private && !in.ConfirmPrivateAccess {
		return AssociatedRepo{}, ErrPrivateAccessUnconfirmed
	}

	authStatus := strings.TrimSpace(in.AuthorizationStatus)
	if authStatus == "" {
		if in.ConfirmPrivateAccess || !repoMeta.Private {
			authStatus = target.AuthStatusDeclaredAuthorized
		} else {
			authStatus = target.AuthStatusPendingVerification
		}
	}
	if authStatus != target.AuthStatusDeclaredAuthorized && authStatus != target.AuthStatusPendingVerification {
		return AssociatedRepo{}, fmt.Errorf("%w: authorization_status must be declared_authorized or pending_verification", ErrValidation)
	}
	authNote := strings.TrimSpace(in.AuthorizationNote)
	if len(authNote) > target.MaxAuthorizationNoteLength {
		return AssociatedRepo{}, fmt.Errorf("%w: authorization_note too long", ErrValidation)
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = repoMeta.FullName
	}
	normName, err := target.NormalizeTargetName(name)
	if err != nil {
		return AssociatedRepo{}, fmt.Errorf("%w: invalid target name", ErrValidation)
	}

	branch := strings.TrimSpace(in.DefaultBranch)
	if branch == "" {
		branch = repoMeta.DefaultBranch
	}
	if branch == "" {
		branch = "main"
	}
	if _, err := ValidateRef(branch); err != nil {
		return AssociatedRepo{}, err
	}

	canonicalRepoURL := fmt.Sprintf("https://github.com/%s/%s", owner, repo)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssociatedRepo{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Upsert or link existing target in the same project safely without duplicating.
	var existingTargetID string
	lookupErr := tx.QueryRowContext(ctx, `
		SELECT id::text FROM project_targets
		 WHERE project_id = $1::uuid AND target_type = 'github_repo' AND LOWER(repo_url) = LOWER($2)
		 LIMIT 1`, pid, canonicalRepoURL).Scan(&existingTargetID)

	now := time.Now().UTC()
	var targetID string
	if errors.Is(lookupErr, sql.ErrNoRows) {
		targetID, err = newUUIDv4()
		if err != nil {
			return AssociatedRepo{}, err
		}
		err = tx.QueryRowContext(ctx, `
			INSERT INTO project_targets (
				id, project_id, target_type, name, repo_url, default_branch,
				authorization_status, authorization_note, github_connection_id,
				is_private_lab, private_lab_endpoints, validation_status, last_validated_at
			) VALUES (
				$1::uuid, $2::uuid, 'github_repo', $3, $4, $5,
				$6, $7, $8::uuid,
				FALSE, '[]'::jsonb, 'valid', $9
			) RETURNING id::text`,
			targetID, pid, normName, canonicalRepoURL, branch,
			authStatus, authNote, conn.ID, now,
		).Scan(&targetID)
		if err != nil {
			if isUniqueViolation(err) {
				return AssociatedRepo{}, fmt.Errorf("%w: target name or repository already exists in project", ErrConflict)
			}
			return AssociatedRepo{}, fmt.Errorf("create github target: %w", err)
		}
		// Auto-create strict read-only target_scopes row.
		hostsJSON := `["github.com","api.github.com","codeload.github.com"]`
		methodsJSON := `["GET","HEAD","OPTIONS"]`
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO target_scopes (
				target_id, allowed_hosts, include_paths, exclude_paths,
				allowed_methods, allow_active_scan, allow_auto_register, updated_by
			) VALUES (
				$1::uuid, $2::jsonb, '["/*"]'::jsonb, '[]'::jsonb,
				$3::jsonb, FALSE, FALSE, $4::uuid
			) ON CONFLICT (target_id) DO NOTHING`, targetID, hostsJSON, methodsJSON, uid); err != nil {
			return AssociatedRepo{}, fmt.Errorf("create github target scope: %w", err)
		}
	} else if lookupErr == nil {
		targetID = existingTargetID
		if _, err := tx.ExecContext(ctx, `
			UPDATE project_targets
			   SET github_connection_id = $2::uuid,
			       default_branch = $3,
			       authorization_status = $4,
			       authorization_note = CASE WHEN $5 <> '' THEN $5 ELSE authorization_note END,
			       validation_status = 'valid',
			       last_validated_at = $6,
			       updated_at = NOW()
			 WHERE id = $1::uuid AND project_id = $7::uuid`,
			targetID, conn.ID, branch, authStatus, authNote, now, pid); err != nil {
			return AssociatedRepo{}, fmt.Errorf("link existing github target: %w", err)
		}
	} else {
		return AssociatedRepo{}, lookupErr
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &uid,
		ActorIP:    actor.ActorIP,
		EventType:  "github_repository.associated",
		EntityType: "project_targets",
		EntityID:   targetID,
		ProjectID:  &pid,
		Metadata: map[string]any{
			"github_connection_id": conn.ID,
			"repo_full_name":       repoMeta.FullName,
			"repo_private":         repoMeta.Private,
			"default_branch":       branch,
			"authorization_status": authStatus,
			"read_only_enforced":   true,
		},
	}); err != nil {
		return AssociatedRepo{}, err
	}

	if err := tx.Commit(); err != nil {
		return AssociatedRepo{}, err
	}

	connIDCopy := conn.ID
	connLabel := conn.Label
	connStatus := conn.Status
	login := conn.GitHubAccountLogin
	branchCopy := branch
	return AssociatedRepo{
		TargetID:            targetID,
		ProjectID:           pid,
		Name:                normName,
		RepoURL:             canonicalRepoURL,
		DefaultBranch:       &branchCopy,
		AuthorizationStatus: authStatus,
		AuthorizationNote:   authNote,
		ValidationStatus:    target.ValidationValid,
		GitHubConnectionID:  &connIDCopy,
		ConnectionLabel:     &connLabel,
		ConnectionStatus:    &connStatus,
		GitHubAccountLogin:  &login,
		ReadOnlyEnforced:    true,
		CreatedAt:           now.Format(time.RFC3339),
	}, nil
}

// ListProjectRepositories lists github_repo targets linked to projectID owned by actorUserID.
func (s *Service) ListProjectRepositories(ctx context.Context, actorUserID, projectID string) ([]AssociatedRepo, error) {
	uid, pid, err := s.verifyProjectOwner(ctx, actorUserID, projectID)
	if err != nil {
		return nil, err
	}
	_ = uid
	return s.repo.ListAssociatedRepos(ctx, pid)
}

// GetTargetMetadata retrieves live read-only GitHub metadata for a project's linked target.
func (s *Service) GetTargetMetadata(ctx context.Context, actorUserID, projectID, targetID string) (RepositorySummary, RateLimitInfo, error) {
	connID, owner, repo, err := s.resolveProjectTargetRepo(ctx, actorUserID, projectID, targetID)
	if err != nil {
		return RepositorySummary{}, RateLimitInfo{}, err
	}
	return s.GetRepositoryMetadata(ctx, actorUserID, connID, owner, repo)
}

// GetTargetTree retrieves a bounded read-only tree for a project's linked target.
func (s *Service) GetTargetTree(ctx context.Context, actorUserID, projectID, targetID, ref string, recursive bool, maxEntries int) (TreeResult, error) {
	connID, owner, repo, err := s.resolveProjectTargetRepo(ctx, actorUserID, projectID, targetID)
	if err != nil {
		return TreeResult{}, err
	}
	return s.GetRepositoryTree(ctx, actorUserID, connID, owner, repo, ref, recursive, maxEntries)
}

// GetTargetFileContent retrieves a bounded, secret-redacted read-only file preview for a project's linked target.
func (s *Service) GetTargetFileContent(ctx context.Context, actorUserID, projectID, targetID, filePath, ref string) (ContentResult, error) {
	connID, owner, repo, err := s.resolveProjectTargetRepo(ctx, actorUserID, projectID, targetID)
	if err != nil {
		return ContentResult{}, err
	}
	return s.GetRepositoryFileContent(ctx, actorUserID, connID, owner, repo, filePath, ref)
}

// ResolveTokenForAcquisition resolves a short-lived read-only token for host-side source-audit acquisition.
// NEVER expose this via HTTP API or pass it into untrusted worker containers.
func (s *Service) ResolveTokenForAcquisition(ctx context.Context, ownerUserID, connID string) (string, error) {
	c, cred, err := s.loadAndDecryptActive(ctx, ownerUserID, connID)
	if err != nil {
		return "", err
	}
	defer zeroCredential(&cred)
	client, err := s.clientForConnection(c)
	if err != nil {
		return "", err
	}
	tok, _, err := client.ResolveReadOnlyAccessToken(ctx, cred)
	return tok, err
}

func (s *Service) resolveProjectTargetRepo(ctx context.Context, actorUserID, projectID, targetID string) (connID, owner, repo string, err error) {
	uid, pid, err := s.verifyProjectOwner(ctx, actorUserID, projectID)
	if err != nil {
		return "", "", "", err
	}
	tid, ok := project.NormalizeUUID(targetID)
	if !ok {
		return "", "", "", ErrValidation
	}
	repoURL, rawConnID, projOwner, err := s.repo.LookupTargetConnection(ctx, pid, tid)
	if err != nil {
		return "", "", "", err
	}
	if projOwner != uid {
		return "", "", "", ErrForbidden
	}
	u, pErr := url.Parse(repoURL)
	if pErr != nil {
		return "", "", "", ErrValidation
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", "", ErrValidation
	}
	o, r, vErr := ValidateRepoOwnerAndName(parts[0], parts[1])
	if vErr != nil {
		return "", "", "", vErr
	}
	return rawConnID, o, r, nil
}

func (s *Service) verifyProjectOwner(ctx context.Context, actorUserID, projectID string) (string, string, error) {
	uid, ok := project.NormalizeUUID(actorUserID)
	if !ok {
		return "", "", ErrValidation
	}
	pid, ok := project.NormalizeUUID(projectID)
	if !ok {
		return "", "", ErrValidation
	}
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT created_by::text FROM projects WHERE id = $1::uuid`, pid).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if owner != uid {
		return "", "", ErrForbidden
	}
	return uid, pid, nil
}

func (s *Service) loadOwnedConnection(ctx context.Context, actorUserID, connID string) (Connection, error) {
	uid, ok := project.NormalizeUUID(actorUserID)
	if !ok {
		return Connection{}, ErrValidation
	}
	cid, ok := project.NormalizeUUID(connID)
	if !ok {
		return Connection{}, ErrValidation
	}
	c, err := s.repo.GetByID(ctx, cid)
	if err != nil {
		return Connection{}, err
	}
	if c.UserID != uid {
		return Connection{}, ErrForbidden
	}
	return c, nil
}

func (s *Service) loadAndDecryptActive(ctx context.Context, actorUserID, connID string) (Connection, ConnectionCredential, error) {
	c, cred, err := s.loadAndDecryptForValidation(ctx, actorUserID, connID)
	if err != nil {
		return Connection{}, ConnectionCredential{}, err
	}
	if c.Status != StatusActive {
		zeroCredential(&cred)
		return Connection{}, ConnectionCredential{}, ErrConnectionInactive
	}
	return c, cred, nil
}

func (s *Service) loadAndDecryptForValidation(ctx context.Context, actorUserID, connID string) (Connection, ConnectionCredential, error) {
	c, err := s.loadOwnedConnection(ctx, actorUserID, connID)
	if err != nil {
		return Connection{}, ConnectionCredential{}, err
	}
	if c.Status == StatusRevoked || c.Status == StatusDisconnected || !c.HasCredential {
		return Connection{}, ConnectionCredential{}, ErrConnectionInactive
	}
	plain, err := s.vault.Decrypt(c.CredentialEncrypted, c.CredentialNonce, crypto.AADContext{
		Table:     crypto.TableGitHubConnections,
		RecordID:  c.ID,
		ProjectID: crypto.GlobalProjectScopeID,
	})
	if err != nil {
		return Connection{}, ConnectionCredential{}, fmt.Errorf("decrypt github credential: %w", err)
	}
	defer crypto.ZeroBytes(plain)

	var cred ConnectionCredential
	if err := json.Unmarshal(plain, &cred); err != nil {
		return Connection{}, ConnectionCredential{}, errors.New("githubconn: corrupted vault payload")
	}
	return c, cred, nil
}

func (s *Service) clientForConnection(c Connection) (*Client, error) {
	cfg := s.clientCfg
	if strings.TrimSpace(c.APIBaseURL) != "" {
		cfg.APIBaseURL = c.APIBaseURL
	}
	return NewClient(cfg)
}

func (s *Service) recordAuditBestEffort(ctx context.Context, actor ActorContext, projectID *string, eventType, entityID string, meta map[string]any) error {
	uid, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &uid,
		ActorIP:    actor.ActorIP,
		EventType:  eventType,
		EntityType: "github_connections",
		EntityID:   entityID,
		ProjectID:  projectID,
		Metadata:   meta,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func zeroCredential(c *ConnectionCredential) {
	if c == nil {
		return
	}
	c.Token = ""
	c.PrivateKeyPEM = ""
}

func extractErrorCode(err error) string {
	var ae *APIError
	if errors.As(err, &ae) && ae.Code != "" {
		return ae.Code
	}
	return ErrCodeUpstreamError
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
