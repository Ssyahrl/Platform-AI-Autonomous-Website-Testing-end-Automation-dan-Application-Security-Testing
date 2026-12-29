package githubconn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Repository persists github_connections records and project_targets associations.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// InsertTx inserts a new github_connections row.
func (r *Repository) InsertTx(ctx context.Context, tx *sql.Tx, c Connection) (Connection, error) {
	scopesJSON, err := json.Marshal(nonNilStrings(c.GrantedScopes))
	if err != nil {
		return Connection{}, err
	}
	var out Connection
	var scopesRaw []byte
	var acctID, instID, appID sql.NullInt64
	var errCode sql.NullString
	var lastVal, rlReset, revokedAt sql.NullTime
	var rlRem sql.NullInt32
	err = tx.QueryRowContext(ctx, `
		INSERT INTO github_connections (
			id, user_id, auth_type, label, api_base_url,
			github_account_login, github_account_id, github_account_type,
			installation_id, app_id,
			credential_encrypted, credential_nonce, token_fingerprint,
			granted_scopes, permission_warning, read_only_enforced,
			status, last_error_code, last_validated_at,
			rate_limit_remaining, rate_limit_reset_at
		) VALUES (
			$1::uuid, $2::uuid, $3, $4, $5,
			$6, $7, $8,
			$9, $10,
			$11, $12, $13,
			$14::jsonb, $15, TRUE,
			$16, $17, $18,
			$19, $20
		)
		RETURNING id::text, user_id::text, auth_type, label, api_base_url,
		          github_account_login, github_account_id, github_account_type,
		          installation_id, app_id, token_fingerprint,
		          granted_scopes, permission_warning, read_only_enforced,
		          status, last_error_code, last_validated_at,
		          rate_limit_remaining, rate_limit_reset_at, revoked_at,
		          created_at, updated_at`,
		c.ID, c.UserID, c.AuthType, c.Label, c.APIBaseURL,
		c.GitHubAccountLogin, nullInt64Ptr(c.GitHubAccountID), c.GitHubAccountType,
		nullInt64Ptr(c.InstallationID), nullInt64Ptr(c.AppID),
		c.CredentialEncrypted, c.CredentialNonce, c.TokenFingerprint,
		scopesJSON, c.PermissionWarning,
		c.Status, nullStringPtr(c.LastErrorCode), nullTimePtr(c.LastValidatedAt),
		nullIntPtr(c.RateLimitRemaining), nullTimePtr(c.RateLimitResetAt),
	).Scan(
		&out.ID, &out.UserID, &out.AuthType, &out.Label, &out.APIBaseURL,
		&out.GitHubAccountLogin, &acctID, &out.GitHubAccountType,
		&instID, &appID, &out.TokenFingerprint,
		&scopesRaw, &out.PermissionWarning, &out.ReadOnlyEnforced,
		&out.Status, &errCode, &lastVal,
		&rlRem, &rlReset, &revokedAt,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return Connection{}, fmt.Errorf("%w: connection label already exists", ErrConflict)
		}
		return Connection{}, fmt.Errorf("insert github connection: %w", err)
	}
	hydrateConnectionNulls(&out, acctID, instID, appID, scopesRaw, errCode, lastVal, rlRem, rlReset, revokedAt)
	out.HasCredential = len(c.CredentialEncrypted) > 0
	return out, nil
}

// ListByUser returns all sanitized connections owned by userID.
func (r *Repository) ListByUser(ctx context.Context, userID string) ([]Connection, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id::text, user_id::text, auth_type, label, api_base_url,
		       github_account_login, github_account_id, github_account_type,
		       installation_id, app_id,
		       (credential_encrypted IS NOT NULL AND credential_nonce IS NOT NULL) AS has_cred,
		       token_fingerprint, granted_scopes, permission_warning, read_only_enforced,
		       status, last_error_code, last_validated_at,
		       rate_limit_remaining, rate_limit_reset_at, revoked_at,
		       created_at, updated_at
		  FROM github_connections
		 WHERE user_id = $1::uuid
		 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list github connections: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Connection, 0)
	for rows.Next() {
		var c Connection
		var scopesRaw []byte
		var acctID, instID, appID sql.NullInt64
		var errCode sql.NullString
		var lastVal, rlReset, revokedAt sql.NullTime
		var rlRem sql.NullInt32
		if sErr := rows.Scan(
			&c.ID, &c.UserID, &c.AuthType, &c.Label, &c.APIBaseURL,
			&c.GitHubAccountLogin, &acctID, &c.GitHubAccountType,
			&instID, &appID, &c.HasCredential,
			&c.TokenFingerprint, &scopesRaw, &c.PermissionWarning, &c.ReadOnlyEnforced,
			&c.Status, &errCode, &lastVal,
			&rlRem, &rlReset, &revokedAt,
			&c.CreatedAt, &c.UpdatedAt,
		); sErr != nil {
			return nil, fmt.Errorf("scan github connection: %w", sErr)
		}
		hydrateConnectionNulls(&c, acctID, instID, appID, scopesRaw, errCode, lastVal, rlRem, rlReset, revokedAt)
		items = append(items, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// GetByID returns a connection including encrypted vault columns (for internal service use only).
func (r *Repository) GetByID(ctx context.Context, connID string) (Connection, error) {
	var c Connection
	var scopesRaw []byte
	var acctID, instID, appID sql.NullInt64
	var errCode sql.NullString
	var lastVal, rlReset, revokedAt sql.NullTime
	var rlRem sql.NullInt32
	err := r.db.QueryRowContext(ctx, `
		SELECT id::text, user_id::text, auth_type, label, api_base_url,
		       github_account_login, github_account_id, github_account_type,
		       installation_id, app_id,
		       credential_encrypted, credential_nonce,
		       token_fingerprint, granted_scopes, permission_warning, read_only_enforced,
		       status, last_error_code, last_validated_at,
		       rate_limit_remaining, rate_limit_reset_at, revoked_at,
		       created_at, updated_at
		  FROM github_connections
		 WHERE id = $1::uuid`, connID).Scan(
		&c.ID, &c.UserID, &c.AuthType, &c.Label, &c.APIBaseURL,
		&c.GitHubAccountLogin, &acctID, &c.GitHubAccountType,
		&instID, &appID,
		&c.CredentialEncrypted, &c.CredentialNonce,
		&c.TokenFingerprint, &scopesRaw, &c.PermissionWarning, &c.ReadOnlyEnforced,
		&c.Status, &errCode, &lastVal,
		&rlRem, &rlReset, &revokedAt,
		&c.CreatedAt, &c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, fmt.Errorf("get github connection: %w", err)
	}
	hydrateConnectionNulls(&c, acctID, instID, appID, scopesRaw, errCode, lastVal, rlRem, rlReset, revokedAt)
	c.HasCredential = len(c.CredentialEncrypted) > 0 && len(c.CredentialNonce) == 12
	return c, nil
}

// UpdateValidationTx updates status, identity, scopes, and rate limit telemetry after validation.
func (r *Repository) UpdateValidationTx(
	ctx context.Context,
	tx *sql.Tx,
	connID, userID, status string,
	errCode *string,
	idInfo *IdentityInfo,
	rl RateLimitInfo,
	checkedAt time.Time,
) (Connection, error) {
	var scopesJSON []byte
	var login, acctType, warn string
	var acctID *int64
	if idInfo != nil {
		login = idInfo.Login
		acctType = idInfo.AccountType
		acctID = idInfo.AccountID
		warn = idInfo.PermissionWarning
		scopesJSON, _ = json.Marshal(nonNilStrings(idInfo.GrantedScopes))
	}
	var out Connection
	var scopesRaw []byte
	var outAcctID, instID, appID sql.NullInt64
	var outErrCode sql.NullString
	var lastVal, rlReset, revokedAt sql.NullTime
	var rlRem sql.NullInt32
	err := tx.QueryRowContext(ctx, `
		UPDATE github_connections
		   SET status = $3,
		       last_error_code = $4,
		       last_validated_at = $5,
		       github_account_login = CASE WHEN $6 <> '' THEN $6 ELSE github_account_login END,
		       github_account_id = COALESCE($7, github_account_id),
		       github_account_type = CASE WHEN $8 <> '' THEN $8 ELSE github_account_type END,
		       granted_scopes = COALESCE($9::jsonb, granted_scopes),
		       permission_warning = CASE WHEN $6 <> '' THEN $10 ELSE permission_warning END,
		       rate_limit_remaining = COALESCE($11, rate_limit_remaining),
		       rate_limit_reset_at = COALESCE($12, rate_limit_reset_at),
		       updated_at = NOW()
		 WHERE id = $1::uuid AND user_id = $2::uuid
		   AND status NOT IN ('revoked', 'disconnected')
		RETURNING id::text, user_id::text, auth_type, label, api_base_url,
		          github_account_login, github_account_id, github_account_type,
		          installation_id, app_id,
		          (credential_encrypted IS NOT NULL AND credential_nonce IS NOT NULL),
		          token_fingerprint, granted_scopes, permission_warning, read_only_enforced,
		          status, last_error_code, last_validated_at,
		          rate_limit_remaining, rate_limit_reset_at, revoked_at,
		          created_at, updated_at`,
		connID, userID, status, nullStringPtr(errCode), checkedAt,
		login, nullInt64Ptr(acctID), acctType, nullBytesOrNil(scopesJSON), warn,
		nullIntPtr(rl.Remaining), nullTimePtr(rl.ResetAt),
	).Scan(
		&out.ID, &out.UserID, &out.AuthType, &out.Label, &out.APIBaseURL,
		&out.GitHubAccountLogin, &outAcctID, &out.GitHubAccountType,
		&instID, &appID, &out.HasCredential,
		&out.TokenFingerprint, &scopesRaw, &out.PermissionWarning, &out.ReadOnlyEnforced,
		&out.Status, &outErrCode, &lastVal,
		&rlRem, &rlReset, &revokedAt,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrConnectionInactive
	}
	if err != nil {
		return Connection{}, fmt.Errorf("update github connection validation: %w", err)
	}
	hydrateConnectionNulls(&out, outAcctID, instID, appID, scopesRaw, outErrCode, lastVal, rlRem, rlReset, revokedAt)
	return out, nil
}

// DisconnectTx wipes encrypted credentials and transitions status to disconnected or revoked.
func (r *Repository) DisconnectTx(ctx context.Context, tx *sql.Tx, connID, userID, nextStatus string, now time.Time) (Connection, error) {
	var out Connection
	var scopesRaw []byte
	var acctID, instID, appID sql.NullInt64
	var errCode sql.NullString
	var lastVal, rlReset, revokedAt sql.NullTime
	var rlRem sql.NullInt32
	err := tx.QueryRowContext(ctx, `
		UPDATE github_connections
		   SET status = $3,
		       credential_encrypted = NULL,
		       credential_nonce = NULL,
		       token_fingerprint = '',
		       revoked_at = $4,
		       last_error_code = NULL,
		       updated_at = NOW()
		 WHERE id = $1::uuid AND user_id = $2::uuid
		RETURNING id::text, user_id::text, auth_type, label, api_base_url,
		          github_account_login, github_account_id, github_account_type,
		          installation_id, app_id,
		          (credential_encrypted IS NOT NULL AND credential_nonce IS NOT NULL),
		          token_fingerprint, granted_scopes, permission_warning, read_only_enforced,
		          status, last_error_code, last_validated_at,
		          rate_limit_remaining, rate_limit_reset_at, revoked_at,
		          created_at, updated_at`,
		connID, userID, nextStatus, now,
	).Scan(
		&out.ID, &out.UserID, &out.AuthType, &out.Label, &out.APIBaseURL,
		&out.GitHubAccountLogin, &acctID, &out.GitHubAccountType,
		&instID, &appID, &out.HasCredential,
		&out.TokenFingerprint, &scopesRaw, &out.PermissionWarning, &out.ReadOnlyEnforced,
		&out.Status, &errCode, &lastVal,
		&rlRem, &rlReset, &revokedAt,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, fmt.Errorf("disconnect github connection: %w", err)
	}
	hydrateConnectionNulls(&out, acctID, instID, appID, scopesRaw, errCode, lastVal, rlRem, rlReset, revokedAt)
	return out, nil
}

// ListAssociatedRepos returns all github_repo targets in a project along with sanitized connection status.
func (r *Repository) ListAssociatedRepos(ctx context.Context, projectID string) ([]AssociatedRepo, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT pt.id::text, pt.project_id::text, pt.name, pt.repo_url, pt.default_branch,
		       pt.authorization_status, pt.authorization_note, pt.validation_status,
		       pt.github_connection_id::text, gc.label, gc.status, gc.github_account_login,
		       COALESCE(gc.read_only_enforced, TRUE), pt.created_at
		  FROM project_targets pt
		  LEFT JOIN github_connections gc ON gc.id = pt.github_connection_id
		 WHERE pt.project_id = $1::uuid AND pt.target_type = 'github_repo'
		 ORDER BY pt.created_at DESC`, projectID)
	if err != nil {
		return nil, fmt.Errorf("list associated github repos: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]AssociatedRepo, 0)
	for rows.Next() {
		var ar AssociatedRepo
		var defBranch, connID, connLabel, connStatus, login sql.NullString
		var ca time.Time
		if sErr := rows.Scan(
			&ar.TargetID, &ar.ProjectID, &ar.Name, &ar.RepoURL, &defBranch,
			&ar.AuthorizationStatus, &ar.AuthorizationNote, &ar.ValidationStatus,
			&connID, &connLabel, &connStatus, &login, &ar.ReadOnlyEnforced, &ca,
		); sErr != nil {
			return nil, sErr
		}
		if defBranch.Valid {
			v := defBranch.String
			ar.DefaultBranch = &v
		}
		if connID.Valid {
			v := connID.String
			ar.GitHubConnectionID = &v
		}
		if connLabel.Valid {
			v := connLabel.String
			ar.ConnectionLabel = &v
		}
		if connStatus.Valid {
			v := connStatus.String
			ar.ConnectionStatus = &v
		}
		if login.Valid {
			v := login.String
			ar.GitHubAccountLogin = &v
		}
		ar.CreatedAt = ca.UTC().Format(time.RFC3339)
		items = append(items, ar)
	}
	return items, rows.Err()
}

// LookupTargetConnection loads the repo URL, project owner, and linked connection ID for a project target.
func (r *Repository) LookupTargetConnection(ctx context.Context, projectID, targetID string) (repoURL string, connID string, ownerID string, err error) {
	var rawConn sql.NullString
	var rawRepo sql.NullString
	var targetType string
	err = r.db.QueryRowContext(ctx, `
		SELECT pt.target_type, pt.repo_url, pt.github_connection_id::text, p.created_by::text
		  FROM project_targets pt
		  JOIN projects p ON p.id = pt.project_id
		 WHERE pt.id = $1::uuid AND pt.project_id = $2::uuid`, targetID, projectID).
		Scan(&targetType, &rawRepo, &rawConn, &ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", ErrNotFound
	}
	if err != nil {
		return "", "", "", err
	}
	if targetType != "github_repo" || !rawRepo.Valid || strings.TrimSpace(rawRepo.String) == "" {
		return "", "", ownerID, fmt.Errorf("%w: target is not a github_repo", ErrValidation)
	}
	if !rawConn.Valid || strings.TrimSpace(rawConn.String) == "" {
		return rawRepo.String, "", ownerID, fmt.Errorf("%w: github_repo target is not linked to a GitHub connection", ErrConnectionInactive)
	}
	return rawRepo.String, rawConn.String, ownerID, nil
}

func hydrateConnectionNulls(
	out *Connection,
	acctID, instID, appID sql.NullInt64,
	scopesRaw []byte,
	errCode sql.NullString,
	lastVal sql.NullTime,
	rlRem sql.NullInt32,
	rlReset, revokedAt sql.NullTime,
) {
	if acctID.Valid {
		v := acctID.Int64
		out.GitHubAccountID = &v
	}
	if instID.Valid {
		v := instID.Int64
		out.InstallationID = &v
	}
	if appID.Valid {
		v := appID.Int64
		out.AppID = &v
	}
	if len(scopesRaw) > 0 {
		_ = json.Unmarshal(scopesRaw, &out.GrantedScopes)
	}
	if out.GrantedScopes == nil {
		out.GrantedScopes = []string{}
	}
	if errCode.Valid {
		v := errCode.String
		out.LastErrorCode = &v
	}
	if lastVal.Valid {
		t := lastVal.Time.UTC()
		out.LastValidatedAt = &t
	}
	if rlRem.Valid {
		v := int(rlRem.Int32)
		out.RateLimitRemaining = &v
	}
	if rlReset.Valid {
		t := rlReset.Time.UTC()
		out.RateLimitResetAt = &t
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		out.RevokedAt = &t
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nullInt64Ptr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullIntPtr(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullStringPtr(p *string) any {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	return strings.TrimSpace(*p)
}

func nullTimePtr(p *time.Time) any {
	if p == nil {
		return nil
	}
	return p.UTC()
}

func nullBytesOrNil(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}
