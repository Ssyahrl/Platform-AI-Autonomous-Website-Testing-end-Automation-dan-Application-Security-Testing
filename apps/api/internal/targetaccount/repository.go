package targetaccount

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

const emailProviderColumns = `
    id::text,
    project_id::text,
    name,
    provider_kind,
    endpoint_url,
    credentials_encrypted,
    credentials_nonce,
    credentials_masked,
    is_private_lab,
    private_lab_endpoints,
    is_enabled,
    connection_status,
    last_latency_ms,
    last_error,
    last_tested_at,
    created_by::text,
    created_at,
    updated_at`

const targetAccountColumns = `
    id::text,
    project_id::text,
    target_id::text,
    email_provider_id::text,
    created_by_execution_id::text,
    account_label,
    username,
    email,
    password_encrypted,
    password_nonce,
    profile_data_encrypted,
    profile_data_nonce,
    account_origin,
    registration_status,
    blocked_reason,
    created_by::text,
    revoked_at,
    created_at,
    updated_at`

// Repository manages PostgreSQL persistence for test_email_providers and target_accounts.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed targetaccount Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetPrimaryEmailProvider returns the most recently updated test_email_provider for projectID.
func (r *Repository) GetPrimaryEmailProvider(ctx context.Context, projectID string) (TestEmailProvider, error) {
	const sqlQuery = `
SELECT` + emailProviderColumns + `
FROM test_email_providers
WHERE project_id = $1::uuid
ORDER BY updated_at DESC, id DESC
LIMIT 1`

	p, err := scanEmailProvider(r.db.QueryRowContext(ctx, sqlQuery, projectID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TestEmailProvider{}, ErrNotFound
		}
		return TestEmailProvider{}, fmt.Errorf("get test_email_provider: %w", err)
	}
	return p, nil
}

// GetPrimaryEmailProviderForUpdateTx locks the project's primary test_email_provider FOR UPDATE inside tx.
func (r *Repository) GetPrimaryEmailProviderForUpdateTx(ctx context.Context, tx *sql.Tx, projectID string) (TestEmailProvider, bool, error) {
	if tx == nil {
		return TestEmailProvider{}, false, ErrNilTx
	}
	const sqlQuery = `
SELECT` + emailProviderColumns + `
FROM test_email_providers
WHERE project_id = $1::uuid
ORDER BY updated_at DESC, id DESC
LIMIT 1
FOR UPDATE`

	p, err := scanEmailProvider(tx.QueryRowContext(ctx, sqlQuery, projectID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TestEmailProvider{}, false, nil
		}
		return TestEmailProvider{}, false, fmt.Errorf("lock test_email_provider: %w", err)
	}
	return p, true, nil
}

// EmailProviderExistsInProjectTx verifies providerID belongs to projectID.
func (r *Repository) EmailProviderExistsInProjectTx(ctx context.Context, tx *sql.Tx, providerID, projectID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM test_email_providers WHERE id = $1::uuid AND project_id = $2::uuid)`,
		providerID, projectID,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("verify email_provider project binding: %w", err)
	}
	return exists, nil
}

// EmailProviderWriteParams holds validated and encrypted parameters for inserting/updating a test_email_provider.
type EmailProviderWriteParams struct {
	ID                   string
	ProjectID            string
	Name                 string
	ProviderKind         string
	EndpointURL          string
	CredentialsEncrypted []byte
	CredentialsNonce     []byte
	CredentialsMasked    *string
	IsPrivateLab         bool
	PrivateLabEndpoints  []ssrf.LabEndpoint
	IsEnabled            bool
	ConnectionStatus     string
	LastLatencyMs        *int
	LastError            *string
	LastTestedAt         *time.Time
	CreatedBy            string
}

// InsertEmailProviderTx inserts a new test_email_providers row inside tx.
func (r *Repository) InsertEmailProviderTx(ctx context.Context, tx *sql.Tx, p EmailProviderWriteParams) (TestEmailProvider, error) {
	if tx == nil {
		return TestEmailProvider{}, ErrNilTx
	}
	epJSON, err := marshalEndpoints(p.PrivateLabEndpoints)
	if err != nil {
		return TestEmailProvider{}, err
	}

	const insertSQL = `
INSERT INTO test_email_providers (
    id,
    project_id,
    name,
    provider_kind,
    endpoint_url,
    credentials_encrypted,
    credentials_nonce,
    credentials_masked,
    is_private_lab,
    private_lab_endpoints,
    is_enabled,
    connection_status,
    created_by
)
VALUES (
    $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13::uuid
)
RETURNING` + emailProviderColumns

	out, err := scanEmailProvider(tx.QueryRowContext(
		ctx,
		insertSQL,
		p.ID,
		p.ProjectID,
		p.Name,
		p.ProviderKind,
		p.EndpointURL,
		nilIfEmpty(p.CredentialsEncrypted),
		nilIfEmpty(p.CredentialsNonce),
		p.CredentialsMasked,
		p.IsPrivateLab,
		epJSON,
		p.IsEnabled,
		p.ConnectionStatus,
		p.CreatedBy,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return TestEmailProvider{}, &ConflictError{ReasonCode: "DUPLICATE_EMAIL_PROVIDER", Message: "an email provider with this name already exists in the project"}
		}
		return TestEmailProvider{}, fmt.Errorf("insert test_email_provider: %w", err)
	}
	return out, nil
}

// UpdateEmailProviderTx updates an existing test_email_providers row inside tx.
func (r *Repository) UpdateEmailProviderTx(ctx context.Context, tx *sql.Tx, p EmailProviderWriteParams) (TestEmailProvider, error) {
	if tx == nil {
		return TestEmailProvider{}, ErrNilTx
	}
	epJSON, err := marshalEndpoints(p.PrivateLabEndpoints)
	if err != nil {
		return TestEmailProvider{}, err
	}

	const updateSQL = `
UPDATE test_email_providers
SET name = $2,
    provider_kind = $3,
    endpoint_url = $4,
    credentials_encrypted = $5,
    credentials_nonce = $6,
    credentials_masked = $7,
    is_private_lab = $8,
    private_lab_endpoints = $9::jsonb,
    is_enabled = $10,
    connection_status = $11,
    last_latency_ms = $12,
    last_error = $13,
    last_tested_at = $14,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + emailProviderColumns

	out, err := scanEmailProvider(tx.QueryRowContext(
		ctx,
		updateSQL,
		p.ID,
		p.Name,
		p.ProviderKind,
		p.EndpointURL,
		nilIfEmpty(p.CredentialsEncrypted),
		nilIfEmpty(p.CredentialsNonce),
		p.CredentialsMasked,
		p.IsPrivateLab,
		epJSON,
		p.IsEnabled,
		p.ConnectionStatus,
		p.LastLatencyMs,
		p.LastError,
		p.LastTestedAt,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return TestEmailProvider{}, &ConflictError{ReasonCode: "DUPLICATE_EMAIL_PROVIDER", Message: "an email provider with this name already exists in the project"}
		}
		if errors.Is(err, sql.ErrNoRows) {
			return TestEmailProvider{}, ErrNotFound
		}
		return TestEmailProvider{}, fmt.Errorf("update test_email_provider: %w", err)
	}
	return out, nil
}

// UpdateEmailProviderTestStatusTx records the outcome of a connection test on providerID.
func (r *Repository) UpdateEmailProviderTestStatusTx(
	ctx context.Context,
	tx *sql.Tx,
	providerID string,
	status string,
	latencyMs int,
	lastErr *string,
	testedAt time.Time,
) (TestEmailProvider, error) {
	if tx == nil {
		return TestEmailProvider{}, ErrNilTx
	}
	const sqlUpdate = `
UPDATE test_email_providers
SET connection_status = $2,
    last_latency_ms = $3,
    last_error = $4,
    last_tested_at = $5,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + emailProviderColumns

	p, err := scanEmailProvider(tx.QueryRowContext(ctx, sqlUpdate, providerID, status, latencyMs, lastErr, testedAt.UTC()))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TestEmailProvider{}, ErrNotFound
		}
		return TestEmailProvider{}, fmt.Errorf("update email provider test status: %w", err)
	}
	return p, nil
}

// DeleteEmailProvidersByProjectTx deletes all test_email_providers for projectID inside tx.
func (r *Repository) DeleteEmailProvidersByProjectTx(ctx context.Context, tx *sql.Tx, projectID string) (int64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM test_email_providers WHERE project_id = $1::uuid`, projectID)
	if err != nil {
		return 0, fmt.Errorf("delete test_email_provider: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected delete test_email_provider: %w", err)
	}
	if affected == 0 {
		return 0, ErrNotFound
	}
	return affected, nil
}

// GetAccountOwnerID returns the owning project's created_by UUID for an accountID.
func (r *Repository) GetAccountOwnerID(ctx context.Context, accountID string) (string, error) {
	const sqlQuery = `
SELECT p.created_by::text
FROM target_accounts ta
JOIN projects p ON p.id = ta.project_id
WHERE ta.id = $1::uuid`

	var ownerID string
	if err := r.db.QueryRowContext(ctx, sqlQuery, accountID).Scan(&ownerID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup target_account owner: %w", err)
	}
	return ownerID, nil
}

// AccountWithProjectState bundles a target_accounts row with its parent project owner and status.
type AccountWithProjectState struct {
	Account       TargetAccount
	ProjectOwner  string
	ProjectStatus string
}

// GetAccountWithOwner reads an account and its parent project owner/status without locking.
func (r *Repository) GetAccountWithOwner(ctx context.Context, accountID string) (AccountWithProjectState, error) {
	return r.queryAccountWithOwner(ctx, r.db, accountID, false)
}

// GetAccountWithOwnerForUpdateTx locks the account and parent project FOR UPDATE inside tx.
func (r *Repository) GetAccountWithOwnerForUpdateTx(ctx context.Context, tx *sql.Tx, accountID string) (AccountWithProjectState, error) {
	if tx == nil {
		return AccountWithProjectState{}, ErrNilTx
	}
	return r.queryAccountWithOwner(ctx, tx, accountID, true)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (r *Repository) queryAccountWithOwner(ctx context.Context, q rowQuerier, accountID string, forUpdate bool) (AccountWithProjectState, error) {
	sqlQuery := `
SELECT
    ta.id::text,
    ta.project_id::text,
    ta.target_id::text,
    ta.email_provider_id::text,
    ta.created_by_execution_id::text,
    ta.account_label,
    ta.username,
    ta.email,
    ta.password_encrypted,
    ta.password_nonce,
    ta.profile_data_encrypted,
    ta.profile_data_nonce,
    ta.account_origin,
    ta.registration_status,
    ta.blocked_reason,
    ta.created_by::text,
    ta.revoked_at,
    ta.created_at,
    ta.updated_at,
    p.created_by::text,
    p.status
FROM target_accounts ta
JOIN projects p ON p.id = ta.project_id
WHERE ta.id = $1::uuid`
	if forUpdate {
		sqlQuery += "\nFOR UPDATE OF ta, p"
	}

	var out AccountWithProjectState
	var emailProvID, execID, username, blockedReason sql.NullString
	var revokedAt sql.NullTime

	err := q.QueryRowContext(ctx, sqlQuery, accountID).Scan(
		&out.Account.ID,
		&out.Account.ProjectID,
		&out.Account.TargetID,
		&emailProvID,
		&execID,
		&out.Account.AccountLabel,
		&username,
		&out.Account.Email,
		&out.Account.PasswordEncrypted,
		&out.Account.PasswordNonce,
		&out.Account.ProfileDataEncrypted,
		&out.Account.ProfileDataNonce,
		&out.Account.AccountOrigin,
		&out.Account.RegistrationStatus,
		&blockedReason,
		&out.Account.CreatedBy,
		&revokedAt,
		&out.Account.CreatedAt,
		&out.Account.UpdatedAt,
		&out.ProjectOwner,
		&out.ProjectStatus,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AccountWithProjectState{}, ErrNotFound
		}
		return AccountWithProjectState{}, fmt.Errorf("query target_account with owner: %w", err)
	}
	finalizeScannedAccount(&out.Account, emailProvID, execID, username, blockedReason, revokedAt)
	return out, nil
}

// ListAccountsByProject lists target_accounts for projectID (optionally filtered by targetID).
func (r *Repository) ListAccountsByProject(ctx context.Context, projectID string, targetID *string) ([]TargetAccount, error) {
	const sqlQuery = `
SELECT` + targetAccountColumns + `
FROM target_accounts
WHERE project_id = $1::uuid
  AND ($2::uuid IS NULL OR target_id = $2::uuid)
ORDER BY created_at DESC, id DESC`

	rows, err := r.db.QueryContext(ctx, sqlQuery, projectID, targetID)
	if err != nil {
		return nil, fmt.Errorf("list target_accounts: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]TargetAccount, 0)
	for rows.Next() {
		acc, scanErr := scanTargetAccount(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan target_account: %w", scanErr)
		}
		items = append(items, acc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate target_accounts: %w", err)
	}
	return items, nil
}

// AccountWriteParams holds validated and encrypted parameters for creating/updating a target_account.
type AccountWriteParams struct {
	ID                   string
	ProjectID            string
	TargetID             string
	EmailProviderID      *string
	AccountLabel         string
	Username             *string
	Email                string
	PasswordEncrypted    []byte
	PasswordNonce        []byte
	ProfileDataEncrypted []byte
	ProfileDataNonce     []byte
	AccountOrigin        string
	RegistrationStatus   string
	CreatedBy            string
}

// InsertAccountTx inserts a manual target_accounts row inside tx.
func (r *Repository) InsertAccountTx(ctx context.Context, tx *sql.Tx, p AccountWriteParams) (TargetAccount, error) {
	if tx == nil {
		return TargetAccount{}, ErrNilTx
	}

	const insertSQL = `
INSERT INTO target_accounts (
    id,
    project_id,
    target_id,
    email_provider_id,
    account_label,
    username,
    email,
    password_encrypted,
    password_nonce,
    profile_data_encrypted,
    profile_data_nonce,
    account_origin,
    registration_status,
    created_by
)
VALUES (
    $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::uuid
)
RETURNING` + targetAccountColumns

	acc, err := scanTargetAccount(tx.QueryRowContext(
		ctx,
		insertSQL,
		p.ID,
		p.ProjectID,
		p.TargetID,
		p.EmailProviderID,
		p.AccountLabel,
		p.Username,
		p.Email,
		p.PasswordEncrypted,
		p.PasswordNonce,
		nilIfEmpty(p.ProfileDataEncrypted),
		nilIfEmpty(p.ProfileDataNonce),
		p.AccountOrigin,
		p.RegistrationStatus,
		p.CreatedBy,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return TargetAccount{}, &ConflictError{ReasonCode: "DUPLICATE_ACCOUNT_LABEL", Message: "a target account with this label already exists on the target"}
		}
		return TargetAccount{}, fmt.Errorf("insert target_account: %w", err)
	}
	return acc, nil
}

// UpdateAccountTx updates a non-revoked target_accounts row inside tx.
func (r *Repository) UpdateAccountTx(ctx context.Context, tx *sql.Tx, p AccountWriteParams) (TargetAccount, error) {
	if tx == nil {
		return TargetAccount{}, ErrNilTx
	}

	const updateSQL = `
UPDATE target_accounts
SET email_provider_id = $2::uuid,
    account_label = $3,
    username = $4,
    email = $5,
    password_encrypted = $6,
    password_nonce = $7,
    profile_data_encrypted = $8,
    profile_data_nonce = $9,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + targetAccountColumns

	acc, err := scanTargetAccount(tx.QueryRowContext(
		ctx,
		updateSQL,
		p.ID,
		p.EmailProviderID,
		p.AccountLabel,
		p.Username,
		p.Email,
		p.PasswordEncrypted,
		p.PasswordNonce,
		nilIfEmpty(p.ProfileDataEncrypted),
		nilIfEmpty(p.ProfileDataNonce),
	))
	if err != nil {
		if isUniqueViolation(err) {
			return TargetAccount{}, &ConflictError{ReasonCode: "DUPLICATE_ACCOUNT_LABEL", Message: "a target account with this label already exists on the target"}
		}
		if errors.Is(err, sql.ErrNoRows) {
			return TargetAccount{}, ErrNotFound
		}
		return TargetAccount{}, fmt.Errorf("update target_account: %w", err)
	}
	return acc, nil
}

// RevokeAccountTx marks an account as revoked with revoked_at = COALESCE(revoked_at, NOW()).
func (r *Repository) RevokeAccountTx(ctx context.Context, tx *sql.Tx, accountID string) (TargetAccount, error) {
	if tx == nil {
		return TargetAccount{}, ErrNilTx
	}

	const sqlRevoke = `
UPDATE target_accounts
SET registration_status = 'revoked',
    revoked_at = COALESCE(revoked_at, NOW()),
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING` + targetAccountColumns

	acc, err := scanTargetAccount(tx.QueryRowContext(ctx, sqlRevoke, accountID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TargetAccount{}, ErrNotFound
		}
		return TargetAccount{}, fmt.Errorf("revoke target_account: %w", err)
	}
	return acc, nil
}

// DeleteAccountTx hard-deletes a target_accounts row inside tx.
func (r *Repository) DeleteAccountTx(ctx context.Context, tx *sql.Tx, accountID string) error {
	if tx == nil {
		return ErrNilTx
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM target_accounts WHERE id = $1::uuid`, accountID)
	if err != nil {
		return fmt.Errorf("delete target_account: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected delete target_account: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanEmailProvider(s scanner) (TestEmailProvider, error) {
	var p TestEmailProvider
	var masked, lastErr sql.NullString
	var latency sql.NullInt64
	var testedAt sql.NullTime
	var endpointsRaw []byte

	err := s.Scan(
		&p.ID,
		&p.ProjectID,
		&p.Name,
		&p.ProviderKind,
		&p.EndpointURL,
		&p.CredentialsEncrypted,
		&p.CredentialsNonce,
		&masked,
		&p.IsPrivateLab,
		&endpointsRaw,
		&p.IsEnabled,
		&p.ConnectionStatus,
		&latency,
		&lastErr,
		&testedAt,
		&p.CreatedBy,
		&p.CreatedAt,
		&p.UpdatedAt,
	)
	if err != nil {
		return TestEmailProvider{}, err
	}
	p.HasCredentials = len(p.CredentialsEncrypted) > 0 && len(p.CredentialsNonce) > 0
	if masked.Valid {
		v := masked.String
		p.CredentialsMasked = &v
	} else if p.HasCredentials {
		fallback := "********"
		p.CredentialsMasked = &fallback
	}
	if latency.Valid {
		v := int(latency.Int64)
		p.LastLatencyMs = &v
	}
	if lastErr.Valid {
		v := lastErr.String
		p.LastError = &v
	}
	if testedAt.Valid {
		ts := testedAt.Time.UTC()
		p.LastTestedAt = &ts
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()

	eps := make([]ssrf.LabEndpoint, 0)
	if len(endpointsRaw) > 0 {
		if err := json.Unmarshal(endpointsRaw, &eps); err != nil {
			return TestEmailProvider{}, fmt.Errorf("unmarshal email provider private_lab_endpoints: %w", err)
		}
	}
	p.PrivateLabEndpoints = eps
	return p, nil
}

func scanTargetAccount(s scanner) (TargetAccount, error) {
	var a TargetAccount
	var emailProvID, execID, username, blockedReason sql.NullString
	var revokedAt sql.NullTime

	err := s.Scan(
		&a.ID,
		&a.ProjectID,
		&a.TargetID,
		&emailProvID,
		&execID,
		&a.AccountLabel,
		&username,
		&a.Email,
		&a.PasswordEncrypted,
		&a.PasswordNonce,
		&a.ProfileDataEncrypted,
		&a.ProfileDataNonce,
		&a.AccountOrigin,
		&a.RegistrationStatus,
		&blockedReason,
		&a.CreatedBy,
		&revokedAt,
		&a.CreatedAt,
		&a.UpdatedAt,
	)
	if err != nil {
		return TargetAccount{}, err
	}
	finalizeScannedAccount(&a, emailProvID, execID, username, blockedReason, revokedAt)
	return a, nil
}

func finalizeScannedAccount(
	a *TargetAccount,
	emailProvID, execID, username, blockedReason sql.NullString,
	revokedAt sql.NullTime,
) {
	if emailProvID.Valid {
		v := emailProvID.String
		a.EmailProviderID = &v
	}
	if execID.Valid {
		v := execID.String
		a.CreatedByExecutionID = &v
	}
	if username.Valid {
		v := username.String
		a.Username = &v
	}
	if blockedReason.Valid {
		v := blockedReason.String
		a.BlockedReason = &v
	}
	if revokedAt.Valid {
		ts := revokedAt.Time.UTC()
		a.RevokedAt = &ts
	}
	a.PasswordMasked = "********"
	a.HasProfileData = len(a.ProfileDataEncrypted) > 0 && len(a.ProfileDataNonce) > 0
	a.CreatedAt = a.CreatedAt.UTC()
	a.UpdatedAt = a.UpdatedAt.UTC()
}

func marshalEndpoints(eps []ssrf.LabEndpoint) (string, error) {
	if len(eps) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(eps)
	if err != nil {
		return "", fmt.Errorf("marshal private_lab_endpoints: %w", err)
	}
	return string(b), nil
}

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
