package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth/password"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

const (
	// InvitationTTL is the 24-hour validity window for single-use QA Engineer invitations (ADR-012).
	InvitationTTL = 24 * time.Hour

	// MinInvitationTokenLength aligns with OpenAPI AcceptInvitationRequest.token.minLength.
	MinInvitationTokenLength = 16
	// MaxInvitationTokenLength bounds incoming invitation tokens before SHA-256 hashing.
	MaxInvitationTokenLength = 256
)

var (
	// ErrUserAlreadyExists indicates the invited email already belongs to a registered account.
	ErrUserAlreadyExists = errors.New("auth: a user with this email already exists")
	// ErrInvitationPending indicates a non-expired invitation already exists for the email.
	ErrInvitationPending = errors.New("auth: an active invitation is already pending for this email")
	// ErrInvitationInvalidOrExpired indicates the token was not found, malformed, or past its 24h TTL.
	ErrInvitationInvalidOrExpired = errors.New("auth: invitation token is invalid or has expired")
	// ErrInvitationAlreadyConsumed indicates the target account is no longer awaiting activation.
	ErrInvitationAlreadyConsumed = errors.New("auth: invitation has already been used or account is not pending activation")
)

// InvitationResult contains metadata returned once to the inviting QA Engineer.
// InvitationToken is marked json:"-" on internal structs and explicitly exposed
// only in CreateInvitationResponseDTO during creation.
type InvitationResult struct {
	UserID          string
	Email           string
	FullName        string
	InvitationToken string // #nosec G117 -- returned once on creation; never persisted or logged
	ExpiresAt       time.Time
	Reissued        bool
}

// GenerateInvitationToken produces a cryptographically random 32-byte single-use
// invitation token ("inv_...") and its 64-character lowercase SHA-256 hex digest.
func GenerateInvitationToken() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("auth: generate invitation token: %w", err)
	}
	rawToken := "inv_" + base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, HashOpaqueToken(rawToken), nil
}

// ValidateCreateInvitationInput validates CreateInvitationRequest bounds and returns
// normalized lowercase email and trimmed full name.
func ValidateCreateInvitationInput(rawEmail, rawFullName string) (string, string, error) {
	normEmail, err := user.NormalizeEmail(rawEmail)
	if err != nil {
		return "", "", fmt.Errorf("%w: invalid email address", ErrValidation)
	}
	normName, err := user.NormalizeFullName(rawFullName)
	if err != nil {
		return "", "", fmt.Errorf("%w: full_name must be 2..150 characters", ErrValidation)
	}
	return normEmail, normName, nil
}

// ValidateAcceptInvitationInput validates AcceptInvitationRequest bounds
// (token >= 16 chars, password 12..128 chars).
func ValidateAcceptInvitationInput(rawToken, rawPassword string) (string, error) {
	trimmedToken := strings.TrimSpace(rawToken)
	if len(trimmedToken) < MinInvitationTokenLength || len(trimmedToken) > MaxInvitationTokenLength || strings.ContainsAny(trimmedToken, " \t\r\n\x00") {
		return "", fmt.Errorf("%w: token must be %d..%d characters", ErrValidation, MinInvitationTokenLength, MaxInvitationTokenLength)
	}
	if err := password.ValidateNew(rawPassword); err != nil {
		return "", fmt.Errorf("%w: %v", ErrValidation, err)
	}
	return trimmedToken, nil
}

// CreateInvitation creates a single-use 24h invitation for an additional qa_engineer
// account and records "user.invited" inside one atomic PostgreSQL transaction (ADR-012).
// Only the SHA-256 hash of invitation_token is persisted.
func (s *Service) CreateInvitation(
	ctx context.Context,
	inviterUserID string,
	rawEmail string,
	rawFullName string,
	actorIP *string,
) (InvitationResult, error) {
	normEmail, normName, err := ValidateCreateInvitationInput(rawEmail, rawFullName)
	if err != nil {
		return InvitationResult{}, err
	}

	normInviterID, err := user.NormalizeUUID("inviter_id", inviterUserID)
	if err != nil {
		return InvitationResult{}, ErrInvalidCredentials
	}

	rawToken, tokenHash, err := GenerateInvitationToken()
	if err != nil {
		return InvitationResult{}, err
	}
	now := s.nowFn().UTC()
	expiresAt := now.Add(InvitationTTL)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return InvitationResult{}, fmt.Errorf("begin create-invitation transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	inviter, err := s.users.GetByID(ctx, normInviterID)
	if err != nil {
		return InvitationResult{}, fmt.Errorf("verify inviter user: %w", err)
	}
	if !inviter.IsActive || inviter.AccountStatus != user.StatusActive || inviter.Role != user.RoleQAEngineer {
		return InvitationResult{}, ErrSessionRevoked
	}

	var (
		invited  user.User
		reissued bool
	)

	existing, err := s.users.GetByEmailForUpdateTx(ctx, tx, normEmail)
	switch {
	case err == nil:
		if existing.AccountStatus != user.StatusInvited {
			return InvitationResult{}, ErrUserAlreadyExists
		}
		if existing.InvitationExpiresAt != nil && existing.InvitationExpiresAt.After(now) {
			return InvitationResult{}, ErrInvitationPending
		}
		invited, err = s.users.ReissueInvitationTx(ctx, tx, existing.ID, normName, normInviterID, tokenHash, expiresAt)
		if err != nil {
			return InvitationResult{}, err
		}
		reissued = true
	case errors.Is(err, user.ErrNotFound):
		invited, err = s.users.CreateInvitedUserTx(ctx, tx, normEmail, normName, normInviterID, tokenHash, expiresAt)
		if err != nil {
			if errors.Is(err, user.ErrEmailAlreadyExists) {
				return InvitationResult{}, ErrUserAlreadyExists
			}
			return InvitationResult{}, err
		}
	default:
		return InvitationResult{}, err
	}

	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &normInviterID,
		ActorIP:    actorIP,
		EventType:  "user.invited",
		EntityType: "users",
		EntityID:   invited.ID,
		Metadata: map[string]any{
			"email":      invited.Email,
			"role":       invited.Role,
			"expires_at": expiresAt.Format(time.RFC3339),
			"reissued":   reissued,
		},
	}); err != nil {
		return InvitationResult{}, fmt.Errorf("record user.invited audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return InvitationResult{}, fmt.Errorf("commit create-invitation transaction: %w", err)
	}

	return InvitationResult{
		UserID:          invited.ID,
		Email:           invited.Email,
		FullName:        invited.FullName,
		InvitationToken: rawToken,
		ExpiresAt:       expiresAt,
		Reissued:        reissued,
	}, nil
}

// AcceptInvitation validates a single-use invitation token under a row lock
// (SELECT ... FOR UPDATE), hashes the new password with Argon2id, activates
// the qa_engineer account, clears invitation_token_hash, and records
// "user.activated" atomically in audit_logs.
func (s *Service) AcceptInvitation(
	ctx context.Context,
	rawToken string,
	rawPassword string,
	actorIP *string,
) (user.User, error) {
	trimmedToken, err := ValidateAcceptInvitationInput(rawToken, rawPassword)
	if err != nil {
		return user.User{}, err
	}

	tokenHash := HashOpaqueToken(trimmedToken)
	now := s.nowFn().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return user.User{}, fmt.Errorf("begin accept-invitation transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	u, err := s.users.GetByInvitationTokenHashForUpdateTx(ctx, tx, tokenHash)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			_ = tx.Rollback()
			password.VerifyDummy(rawPassword)
			s.recordAcceptInvitationFailedBestEffort(ctx, nil, actorIP, "unknown", "token_not_found")
			return user.User{}, ErrInvitationInvalidOrExpired
		}
		return user.User{}, err
	}

	if u.AccountStatus != user.StatusInvited || u.Role != user.RoleQAEngineer {
		uid := u.ID
		_ = tx.Rollback()
		s.recordAcceptInvitationFailedBestEffort(ctx, &uid, actorIP, u.ID, "account_not_invited")
		return user.User{}, ErrInvitationAlreadyConsumed
	}

	if u.InvitationExpiresAt == nil || !u.InvitationExpiresAt.After(now) {
		uid := u.ID
		_ = tx.Rollback()
		s.recordAcceptInvitationFailedBestEffort(ctx, &uid, actorIP, u.ID, "invitation_expired")
		return user.User{}, ErrInvitationInvalidOrExpired
	}

	passwordHash, err := password.Hash(rawPassword)
	if err != nil {
		return user.User{}, fmt.Errorf("hash accepted user password: %w", err)
	}

	activated, err := s.users.ActivateInvitedUserTx(ctx, tx, u.ID, passwordHash)
	if err != nil {
		if errors.Is(err, user.ErrNotInvited) {
			return user.User{}, ErrInvitationAlreadyConsumed
		}
		return user.User{}, err
	}

	meta := map[string]any{
		"email": activated.Email,
		"role":  activated.Role,
	}
	if activated.InvitedBy != nil {
		meta["invited_by"] = *activated.InvitedBy
	}

	actorID := activated.ID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actorIP,
		EventType:  "user.activated",
		EntityType: "users",
		EntityID:   activated.ID,
		Metadata:   meta,
	}); err != nil {
		return user.User{}, fmt.Errorf("record user.activated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return user.User{}, fmt.Errorf("commit accept-invitation transaction: %w", err)
	}

	return activated, nil
}

func (s *Service) recordAcceptInvitationFailedBestEffort(
	ctx context.Context,
	actorID *string,
	actorIP *string,
	entityID string,
	reason string,
) {
	_, _ = s.audit.Record(ctx, auditlog.EntryInput{
		ActorID:    actorID,
		ActorIP:    actorIP,
		EventType:  "auth.invitation_accept_failed",
		EntityType: "users",
		EntityID:   entityID,
		Metadata:   map[string]any{"reason": reason},
	})
}
