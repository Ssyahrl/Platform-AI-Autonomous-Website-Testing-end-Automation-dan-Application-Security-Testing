package user

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const userReturningColumns = `
    id::text,
    email,
    full_name,
    password_hash,
    role,
    account_status,
    invited_by::text,
    invitation_token_hash,
    invitation_expires_at,
    refresh_token_hash,
    refresh_token_expires_at,
    token_version,
    is_active,
    is_owner,
    last_login_at,
    created_at,
    updated_at`

// Repository manages PostgreSQL persistence for the users table.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed user Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

type createActiveUserParams struct {
	email        string
	fullName     string
	passwordHash string
	invitedBy    *string
	isOwner      bool
}

// CountAllTx returns the total number of rows in users within tx.
func (r *Repository) CountAllTx(ctx context.Context, tx *sql.Tx) (int, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return count, nil
}

// ExistsByIDTx checks whether a user with id exists within tx.
func (r *Repository) ExistsByIDTx(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	normID, err := NormalizeUUID("id", id)
	if err != nil {
		return false, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1::uuid)`, normID).Scan(&exists); err != nil {
		return false, fmt.Errorf("check user exists: %w", err)
	}
	return exists, nil
}

// CreateActiveUserTx inserts a new active qa_engineer row inside tx without committing tx.
func (r *Repository) CreateActiveUserTx(ctx context.Context, tx *sql.Tx, p createActiveUserParams) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}

	const insertSQL = `
INSERT INTO users (
    email,
    full_name,
    password_hash,
    role,
    account_status,
    invited_by,
    is_active,
    is_owner
) VALUES (
    $1,
    $2,
    $3,
    $4,
    $5,
    $6,
    TRUE,
    $7
)
RETURNING ` + userReturningColumns

	row := tx.QueryRowContext(
		ctx,
		insertSQL,
		p.email,
		p.fullName,
		p.passwordHash,
		RoleQAEngineer,
		StatusActive,
		p.invitedBy,
		p.isOwner,
	)
	u, err := scanUserRow(row)
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrEmailAlreadyExists
		}
		return User{}, fmt.Errorf("insert active user: %w", err)
	}
	return u, nil
}

// GetByID retrieves a user by UUID.
func (r *Repository) GetByID(ctx context.Context, id string) (User, error) {
	normID, err := NormalizeUUID("id", id)
	if err != nil {
		return User{}, err
	}

	const selectByIDSQL = `
SELECT ` + userReturningColumns + `
FROM users
WHERE id = $1::uuid`

	u, err := scanUserRow(r.db.QueryRowContext(ctx, selectByIDSQL, normID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("get user by id: %w", err)
	}
	return u, nil
}

// GetByEmail retrieves a user by case-insensitive email address.
func (r *Repository) GetByEmail(ctx context.Context, email string) (User, error) {
	normEmail, err := NormalizeEmail(email)
	if err != nil {
		return User{}, err
	}

	const selectByEmailSQL = `
SELECT ` + userReturningColumns + `
FROM users
WHERE LOWER(email) = LOWER($1)`

	u, err := scanUserRow(r.db.QueryRowContext(ctx, selectByEmailSQL, normEmail))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("get user by email: %w", err)
	}
	return u, nil
}

// SetLoginSessionTx updates refresh_token_hash, refresh_token_expires_at, and
// last_login_at inside tx when a QA Engineer successfully logs in.
func (r *Repository) SetLoginSessionTx(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	refreshTokenHash string,
	refreshExpiresAt time.Time,
	loginAt time.Time,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normID, err := NormalizeUUID("id", userID)
	if err != nil {
		return User{}, err
	}

	const loginUpdateSQL = `
UPDATE users
SET refresh_token_hash = $2,
    refresh_token_expires_at = $3,
    last_login_at = $4,
    updated_at = $4
WHERE id = $1::uuid
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(
		ctx,
		loginUpdateSQL,
		normID,
		refreshTokenHash,
		refreshExpiresAt.UTC(),
		loginAt.UTC(),
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("update user login session: %w", err)
	}
	return u, nil
}

// GetByRefreshTokenHashForUpdateTx locks and retrieves the user row owning
// refreshTokenHash inside tx to serialize concurrent refresh-token rotations.
func (r *Repository) GetByRefreshTokenHashForUpdateTx(
	ctx context.Context,
	tx *sql.Tx,
	refreshTokenHash string,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}

	const selectForUpdateSQL = `
SELECT ` + userReturningColumns + `
FROM users
WHERE refresh_token_hash = $1
FOR UPDATE`

	u, err := scanUserRow(tx.QueryRowContext(ctx, selectForUpdateSQL, refreshTokenHash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("lock user by refresh_token_hash: %w", err)
	}
	return u, nil
}

// RotateRefreshTokenTx atomically replaces expectedOldHash with newHash and
// newExpiresAt inside tx. If expectedOldHash no longer matches, ErrNotFound is returned.
func (r *Repository) RotateRefreshTokenTx(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	expectedOldHash string,
	newHash string,
	newExpiresAt time.Time,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normID, err := NormalizeUUID("id", userID)
	if err != nil {
		return User{}, err
	}

	const rotateSQL = `
UPDATE users
SET refresh_token_hash = $3,
    refresh_token_expires_at = $4,
    updated_at = NOW()
WHERE id = $1::uuid
  AND refresh_token_hash = $2
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(
		ctx,
		rotateSQL,
		normID,
		expectedOldHash,
		newHash,
		newExpiresAt.UTC(),
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("rotate user refresh_token_hash: %w", err)
	}
	return u, nil
}

// RevokeSessionTx clears refresh_token_hash/refresh_token_expires_at and
// increments token_version inside tx so both refresh and active access JWTs are
// invalidated immediately.
func (r *Repository) RevokeSessionTx(ctx context.Context, tx *sql.Tx, userID string) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normID, err := NormalizeUUID("id", userID)
	if err != nil {
		return User{}, err
	}

	const revokeSQL = `
UPDATE users
SET refresh_token_hash = NULL,
    refresh_token_expires_at = NULL,
    token_version = token_version + 1,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(ctx, revokeSQL, normID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("revoke user session: %w", err)
	}
	return u, nil
}

// DisableUserTx marks a user disabled (account_status='disabled', is_active=false,
// invalidating refresh_token_hash and incrementing token_version) inside tx
// rather than hard-deleting, preserving audit_logs referential & hash integrity.
func (r *Repository) DisableUserTx(ctx context.Context, tx *sql.Tx, id string) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normID, err := NormalizeUUID("id", id)
	if err != nil {
		return User{}, err
	}

	const disableSQL = `
UPDATE users
SET account_status = $2,
    is_active = FALSE,
    refresh_token_hash = NULL,
    refresh_token_expires_at = NULL,
    invitation_token_hash = NULL,
    invitation_expires_at = NULL,
    token_version = token_version + 1,
    updated_at = NOW()
WHERE id = $1::uuid
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(ctx, disableSQL, normID, StatusDisabled))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("disable user: %w", err)
	}
	return u, nil
}

// GetByEmailForUpdateTx locks and retrieves a user row by normalized email inside tx.
func (r *Repository) GetByEmailForUpdateTx(ctx context.Context, tx *sql.Tx, normEmail string) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}

	const sqlSelectForUpdate = `
SELECT ` + userReturningColumns + `
FROM users
WHERE LOWER(email) = LOWER($1)
FOR UPDATE`

	u, err := scanUserRow(tx.QueryRowContext(ctx, sqlSelectForUpdate, normEmail))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("lock user by email: %w", err)
	}
	return u, nil
}

// CreateInvitedUserTx inserts a new qa_engineer account with status='invited',
// is_active=FALSE, and single-use invitation_token_hash inside tx.
func (r *Repository) CreateInvitedUserTx(
	ctx context.Context,
	tx *sql.Tx,
	email string,
	fullName string,
	invitedBy string,
	tokenHash string,
	expiresAt time.Time,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normInviter, err := NormalizeUUID("invited_by", invitedBy)
	if err != nil {
		return User{}, err
	}

	const insertInvitedSQL = `
INSERT INTO users (
    email,
    full_name,
    password_hash,
    role,
    account_status,
    invited_by,
    invitation_token_hash,
    invitation_expires_at,
    is_active
) VALUES (
    $1,
    $2,
    NULL,
    $3,
    $4,
    $5::uuid,
    $6,
    $7,
    FALSE
)
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(
		ctx,
		insertInvitedSQL,
		email,
		fullName,
		RoleQAEngineer,
		StatusInvited,
		normInviter,
		tokenHash,
		expiresAt.UTC(),
	))
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrEmailAlreadyExists
		}
		return User{}, fmt.Errorf("insert invited user: %w", err)
	}
	return u, nil
}

// ReissueInvitationTx replaces an expired invitation token on an existing 'invited'
// user row inside tx.
func (r *Repository) ReissueInvitationTx(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	fullName string,
	invitedBy string,
	tokenHash string,
	expiresAt time.Time,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normID, err := NormalizeUUID("id", userID)
	if err != nil {
		return User{}, err
	}
	normInviter, err := NormalizeUUID("invited_by", invitedBy)
	if err != nil {
		return User{}, err
	}

	const reissueSQL = `
UPDATE users
SET full_name = $2,
    invited_by = $3::uuid,
    invitation_token_hash = $4,
    invitation_expires_at = $5,
    is_active = FALSE,
    updated_at = NOW()
WHERE id = $1::uuid
  AND account_status = $6
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(
		ctx,
		reissueSQL,
		normID,
		fullName,
		normInviter,
		tokenHash,
		expiresAt.UTC(),
		StatusInvited,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotInvited
		}
		return User{}, fmt.Errorf("reissue user invitation: %w", err)
	}
	return u, nil
}

// GetByInvitationTokenHashForUpdateTx locks and retrieves the user row owning
// invitation_token_hash inside tx to enforce single-use activation under concurrency.
func (r *Repository) GetByInvitationTokenHashForUpdateTx(
	ctx context.Context,
	tx *sql.Tx,
	tokenHash string,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}

	const sqlSelectForUpdate = `
SELECT ` + userReturningColumns + `
FROM users
WHERE invitation_token_hash = $1
FOR UPDATE`

	u, err := scanUserRow(tx.QueryRowContext(ctx, sqlSelectForUpdate, tokenHash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("lock user by invitation_token_hash: %w", err)
	}
	return u, nil
}

// ActivateInvitedUserTx sets password_hash, transitions account_status from
// 'invited' to 'active' with is_active=TRUE, and clears invitation_token_hash
// and invitation_expires_at inside tx so the invitation cannot be reused.
func (r *Repository) ActivateInvitedUserTx(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	passwordHash string,
) (User, error) {
	if tx == nil {
		return User{}, ErrNilTx
	}
	normID, err := NormalizeUUID("id", userID)
	if err != nil {
		return User{}, err
	}

	const activateSQL = `
UPDATE users
SET password_hash = $2,
    account_status = $3,
    is_active = TRUE,
    invitation_token_hash = NULL,
    invitation_expires_at = NULL,
    updated_at = NOW()
WHERE id = $1::uuid
  AND account_status = $4
RETURNING ` + userReturningColumns

	u, err := scanUserRow(tx.QueryRowContext(
		ctx,
		activateSQL,
		normID,
		passwordHash,
		StatusActive,
		StatusInvited,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotInvited
		}
		return User{}, fmt.Errorf("activate invited user: %w", err)
	}
	return u, nil
}

func scanUserRow(row *sql.Row) (User, error) {
	var (
		u                     User
		passwordHash          sql.NullString
		invitedBy             sql.NullString
		invitationTokenHash   sql.NullString
		invitationExpiresAt   sql.NullTime
		refreshTokenHash      sql.NullString
		refreshTokenExpiresAt sql.NullTime
		lastLoginAt           sql.NullTime
	)

	err := row.Scan(
		&u.ID,
		&u.Email,
		&u.FullName,
		&passwordHash,
		&u.Role,
		&u.AccountStatus,
		&invitedBy,
		&invitationTokenHash,
		&invitationExpiresAt,
		&refreshTokenHash,
		&refreshTokenExpiresAt,
		&u.TokenVersion,
		&u.IsActive,
		&u.IsOwner,
		&lastLoginAt,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		return User{}, err
	}

	u.ID = strings.ToLower(strings.TrimSpace(u.ID))
	if passwordHash.Valid {
		s := passwordHash.String
		u.PasswordHash = &s
	}
	if invitedBy.Valid {
		s := strings.ToLower(strings.TrimSpace(invitedBy.String))
		u.InvitedBy = &s
	}
	if invitationTokenHash.Valid {
		s := strings.TrimSpace(invitationTokenHash.String)
		u.InvitationTokenHash = &s
	}
	if invitationExpiresAt.Valid {
		t := invitationExpiresAt.Time.UTC()
		u.InvitationExpiresAt = &t
	}
	if refreshTokenHash.Valid {
		s := strings.TrimSpace(refreshTokenHash.String)
		u.RefreshTokenHash = &s
	}
	if refreshTokenExpiresAt.Valid {
		t := refreshTokenExpiresAt.Time.UTC()
		u.RefreshTokenExpiresAt = &t
	}
	if lastLoginAt.Valid {
		t := lastLoginAt.Time.UTC()
		u.LastLoginAt = &t
	}
	u.CreatedAt = u.CreatedAt.UTC()
	u.UpdatedAt = u.UpdatedAt.UTC()
	return u, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return true
	}
	return false
}
