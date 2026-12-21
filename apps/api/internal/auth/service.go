package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to NewService.
	ErrNilDB = errors.New("auth: database handle must not be nil")
	// ErrNilTokenManager indicates a nil *TokenManager was supplied to NewService.
	ErrNilTokenManager = errors.New("auth: token manager must not be nil")
	// ErrNilAuditService indicates a nil *auditlog.Service was supplied to NewService.
	ErrNilAuditService = errors.New("auth: auditlog service must not be nil")
	// ErrValidation indicates request fields violated OpenAPI LoginRequest bounds.
	ErrValidation = errors.New("auth: validation failed")
	// ErrInvalidCredentials indicates email/password authentication failed or account is inactive.
	ErrInvalidCredentials = errors.New("auth: invalid email or password")
	// ErrSessionRevoked indicates the token_version or active status no longer permits this session.
	ErrSessionRevoked = errors.New("auth: session has been revoked")
)

// SessionResult holds the authenticated user profile and freshly minted tokens.
// Raw tokens carry json:"-" tags so they are only delivered via HttpOnly cookies.
type SessionResult struct {
	User         user.User
	AccessToken  string `json:"-"` // #nosec G117 -- explicitly excluded from JSON encoding
	RefreshToken string `json:"-"` // #nosec G117 -- explicitly excluded from JSON encoding
	ExpiresIn    int
}

// Service implements login, token verification, atomic refresh rotation, and logout revocation.
type Service struct {
	db     *sql.DB
	users  *user.Repository
	audit  *auditlog.Service
	tokens *TokenManager
	nowFn  func() time.Time
}

// NewService constructs an authentication Service.
func NewService(
	db *sql.DB,
	users *user.Repository,
	audit *auditlog.Service,
	tokens *TokenManager,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	if tokens == nil {
		return nil, ErrNilTokenManager
	}
	if users == nil {
		var err error
		users, err = user.NewRepository(db)
		if err != nil {
			return nil, err
		}
	}
	// Warm up dummy Argon2id hash once during initialization so the very first
	// unknown-email request does not incur extra one-time setup variance.
	_ = getDummyPHCHash()

	return &Service{
		db:     db,
		users:  users,
		audit:  audit,
		tokens: tokens,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}, nil
}

// WithClock overrides the time source used for JWT and refresh-token timestamps (for testing).
func (s *Service) WithClock(clock func() time.Time) {
	if clock != nil {
		s.nowFn = clock
	}
}

// ValidateLoginCredentialsFormat validates LoginRequest bounds (email <= 255 valid address,
// password 8..128 bytes without NUL) and returns the normalized lowercase email.
func ValidateLoginCredentialsFormat(rawEmail, password string) (string, error) {
	normEmail, err := user.NormalizeEmail(rawEmail)
	if err != nil {
		return "", fmt.Errorf("%w: invalid email address", ErrValidation)
	}
	if len(password) < MinLoginPasswordLength || len(password) > MaxPasswordLength || strings.ContainsRune(password, '\x00') {
		return "", fmt.Errorf("%w: password must be %d..%d characters", ErrValidation, MinLoginPasswordLength, MaxPasswordLength)
	}
	return normEmail, nil
}

// Login authenticates an active qa_engineer, running dummy Argon2id verification
// on unknown or unactivated accounts to prevent user enumeration, and atomically
// persists refresh_token_hash + last_login_at + auth.login audit log.
func (s *Service) Login(ctx context.Context, rawEmail, password string, actorIP *string) (SessionResult, error) {
	normEmail, err := ValidateLoginCredentialsFormat(rawEmail, password)
	if err != nil {
		return SessionResult{}, err
	}

	u, err := s.users.GetByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			VerifyDummyPassword(password)
			s.recordFailedLoginAuditBestEffort(ctx, nil, actorIP, "unknown", map[string]any{
				"reason": "user_not_found",
			})
			return SessionResult{}, ErrInvalidCredentials
		}
		return SessionResult{}, fmt.Errorf("lookup user for login: %w", err)
	}

	if u.PasswordHash == nil {
		VerifyDummyPassword(password)
		uid := u.ID
		s.recordFailedLoginAuditBestEffort(ctx, &uid, actorIP, u.ID, map[string]any{
			"reason":         "missing_password_hash",
			"account_status": u.AccountStatus,
		})
		return SessionResult{}, ErrInvalidCredentials
	}

	// Always run Argon2id against stored hash even if account is disabled so
	// response latency cannot distinguish active vs disabled accounts.
	passwordOK, verifyErr := VerifyPassword(password, *u.PasswordHash)
	if verifyErr != nil {
		return SessionResult{}, fmt.Errorf("verify password hash: %w", verifyErr)
	}

	if !u.IsActive || u.AccountStatus != user.StatusActive || u.Role != user.RoleQAEngineer {
		uid := u.ID
		s.recordFailedLoginAuditBestEffort(ctx, &uid, actorIP, u.ID, map[string]any{
			"reason":         "account_inactive_or_disabled",
			"account_status": u.AccountStatus,
		})
		return SessionResult{}, ErrInvalidCredentials
	}

	if !passwordOK {
		uid := u.ID
		s.recordFailedLoginAuditBestEffort(ctx, &uid, actorIP, u.ID, map[string]any{
			"reason": "invalid_password",
		})
		return SessionResult{}, ErrInvalidCredentials
	}

	now := s.nowFn().UTC()
	rawRefresh, refreshHash, err := GenerateRefreshToken()
	if err != nil {
		return SessionResult{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SessionResult{}, fmt.Errorf("begin login transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	updatedUser, err := s.users.SetLoginSessionTx(
		ctx,
		tx,
		u.ID,
		refreshHash,
		now.Add(RefreshTokenTTL),
		now,
	)
	if err != nil {
		return SessionResult{}, err
	}

	accessJWT, err := s.tokens.MintAccessToken(updatedUser.ID, updatedUser.Role, updatedUser.TokenVersion, now)
	if err != nil {
		return SessionResult{}, err
	}

	actorID := updatedUser.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actorIP,
		EventType:  "auth.login",
		EntityType: "users",
		EntityID:   updatedUser.ID,
		Metadata: map[string]any{
			"expires_in": AccessTokenTTLSeconds,
			"role":       updatedUser.Role,
		},
	}); err != nil {
		return SessionResult{}, fmt.Errorf("record auth.login audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return SessionResult{}, fmt.Errorf("commit login transaction: %w", err)
	}

	return SessionResult{
		User:         updatedUser,
		AccessToken:  accessJWT,
		RefreshToken: rawRefresh,
		ExpiresIn:    AccessTokenTTLSeconds,
	}, nil
}

// Refresh atomically rotates a valid opaque refresh token using a row-level
// SELECT ... FOR UPDATE lock inside a single PostgreSQL transaction, ensuring
// old or concurrently replayed refresh tokens are deterministically rejected.
func (s *Service) Refresh(ctx context.Context, rawRefreshToken string, actorIP *string) (SessionResult, error) {
	trimmed := strings.TrimSpace(rawRefreshToken)
	if len(trimmed) < 16 || len(trimmed) > 256 {
		return SessionResult{}, ErrInvalidToken
	}

	oldHash := HashOpaqueToken(trimmed)
	newRawRefresh, newRefreshHash, err := GenerateRefreshToken()
	if err != nil {
		return SessionResult{}, err
	}
	now := s.nowFn().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SessionResult{}, fmt.Errorf("begin refresh transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	u, err := s.users.GetByRefreshTokenHashForUpdateTx(ctx, tx, oldHash)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			_ = tx.Rollback()
			s.recordRefreshFailedBestEffort(ctx, nil, actorIP, "unknown", "token_not_found_or_already_rotated")
			return SessionResult{}, ErrInvalidToken
		}
		return SessionResult{}, err
	}

	expired := u.RefreshTokenExpiresAt == nil || !u.RefreshTokenExpiresAt.After(now)
	inactive := !u.IsActive || u.AccountStatus != user.StatusActive || u.Role != user.RoleQAEngineer
	if expired || inactive {
		reason := "refresh_token_expired"
		if inactive {
			reason = "account_inactive_or_disabled"
		}
		if _, revErr := s.users.RevokeSessionTx(ctx, tx, u.ID); revErr == nil {
			uid := u.ID
			_, _ = s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
				ActorID:    &uid,
				ActorIP:    actorIP,
				EventType:  "auth.refresh_failed",
				EntityType: "users",
				EntityID:   u.ID,
				Metadata:   map[string]any{"reason": reason},
			})
			_ = tx.Commit()
		}
		if expired {
			return SessionResult{}, ErrTokenExpired
		}
		return SessionResult{}, ErrSessionRevoked
	}

	updatedUser, err := s.users.RotateRefreshTokenTx(
		ctx,
		tx,
		u.ID,
		oldHash,
		newRefreshHash,
		now.Add(RefreshTokenTTL),
	)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return SessionResult{}, ErrInvalidToken
		}
		return SessionResult{}, err
	}

	accessJWT, err := s.tokens.MintAccessToken(updatedUser.ID, updatedUser.Role, updatedUser.TokenVersion, now)
	if err != nil {
		return SessionResult{}, err
	}

	actorID := updatedUser.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actorIP,
		EventType:  "auth.token_refreshed",
		EntityType: "users",
		EntityID:   updatedUser.ID,
		Metadata: map[string]any{
			"expires_in": AccessTokenTTLSeconds,
		},
	}); err != nil {
		return SessionResult{}, fmt.Errorf("record auth.token_refreshed audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return SessionResult{}, fmt.Errorf("commit refresh transaction: %w", err)
	}

	return SessionResult{
		User:         updatedUser,
		AccessToken:  accessJWT,
		RefreshToken: newRawRefresh,
		ExpiresIn:    AccessTokenTTLSeconds,
	}, nil
}

// Logout revokes the user's refresh session and increments token_version inside
// a single PostgreSQL transaction, immediately invalidating active access JWTs.
func (s *Service) Logout(ctx context.Context, userID string, actorIP *string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin logout transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	revokedUser, err := s.users.RevokeSessionTx(ctx, tx, userID)
	if err != nil {
		return err
	}

	actorID := revokedUser.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actorIP,
		EventType:  "auth.logout",
		EntityType: "users",
		EntityID:   revokedUser.ID,
		Metadata: map[string]any{
			"new_token_version": revokedUser.TokenVersion,
		},
	}); err != nil {
		return fmt.Errorf("record auth.logout audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit logout transaction: %w", err)
	}
	return nil
}

// AuthenticateAccessToken verifies the HS256 JWT signature/expiry and validates
// the subject user's live active status, single qa_engineer role, and token_version.
func (s *Service) AuthenticateAccessToken(ctx context.Context, rawAccessJWT string) (user.User, error) {
	now := s.nowFn().UTC()
	claims, err := s.tokens.ParseAndVerifyAccessToken(rawAccessJWT, now)
	if err != nil {
		return user.User{}, err
	}

	u, err := s.users.GetByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return user.User{}, ErrInvalidToken
		}
		return user.User{}, fmt.Errorf("load authenticated user: %w", err)
	}

	if !u.IsActive || u.AccountStatus != user.StatusActive || u.Role != user.RoleQAEngineer {
		return user.User{}, ErrSessionRevoked
	}
	if u.TokenVersion != claims.TokenVersion {
		return user.User{}, ErrSessionRevoked
	}

	return u, nil
}

func (s *Service) recordFailedLoginAuditBestEffort(
	ctx context.Context,
	actorID *string,
	actorIP *string,
	entityID string,
	metadata map[string]any,
) {
	_, _ = s.audit.Record(ctx, auditlog.EntryInput{
		ActorID:    actorID,
		ActorIP:    actorIP,
		EventType:  "auth.login_failed",
		EntityType: "users",
		EntityID:   entityID,
		Metadata:   metadata,
	})
}

func (s *Service) recordRefreshFailedBestEffort(
	ctx context.Context,
	actorID *string,
	actorIP *string,
	entityID string,
	reason string,
) {
	_, _ = s.audit.Record(ctx, auditlog.EntryInput{
		ActorID:    actorID,
		ActorIP:    actorIP,
		EventType:  "auth.refresh_failed",
		EntityType: "users",
		EntityID:   entityID,
		Metadata:   map[string]any{"reason": reason},
	})
}
