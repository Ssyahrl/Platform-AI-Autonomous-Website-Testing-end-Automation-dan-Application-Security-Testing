// Package user manages SENTRIQ QA Engineer persistence and transactional CLI/invitation
// user provisioning aligned with PRD v5 (single role qa_engineer) and ADR-012.
package user

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

const (
	// RoleQAEngineer is the single permitted role across SENTRIQ (PRD v5 Section 1.3).
	RoleQAEngineer = "qa_engineer"

	// StatusInvited indicates an account created via invitation awaiting activation.
	StatusInvited = "invited"
	// StatusActive indicates an active QA Engineer account able to authenticate.
	StatusActive = "active"
	// StatusDisabled indicates a deactivated account (preserved for audit integrity).
	StatusDisabled = "disabled"

	minFullNameLen = 2
	maxFullNameLen = 150
	maxEmailLen    = 255
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied.
	ErrNilDB = errors.New("user: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied.
	ErrNilTx = errors.New("user: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil *auditlog.Service was supplied.
	ErrNilAuditService = errors.New("user: auditlog service must not be nil")
	// ErrInvalidInput indicates user email, full name, or actor UUID failed validation.
	ErrInvalidInput = errors.New("user: invalid user input")
	// ErrNotFound indicates the requested user record does not exist.
	ErrNotFound = errors.New("user: user not found")
	// ErrEmailAlreadyExists indicates a user with the same case-insensitive email already exists.
	ErrEmailAlreadyExists = errors.New("user: email is already registered")
	// ErrInvitationAlreadyPending indicates an unaccepted, unexpired invitation already exists for email.
	ErrInvitationAlreadyPending = errors.New("user: an active invitation is already pending for this email")
	// ErrNotInvited indicates the target user row is not in 'invited' state.
	ErrNotInvited = errors.New("user: account is not in invited status")
	// ErrSeedAlreadyCompleted indicates seed-user was invoked when at least one user already exists.
	ErrSeedAlreadyCompleted = errors.New("user: initial QA Engineer seed has already been completed")
)

// User represents a persisted SENTRIQ QA Engineer account.
// Sensitive credential hashes carry json:"-" tags so they are never serialized.
type User struct {
	ID                    string     `json:"id"`
	Email                 string     `json:"email"`
	FullName              string     `json:"full_name"`
	PasswordHash          *string    `json:"-"`
	Role                  string     `json:"role"`
	AccountStatus         string     `json:"account_status"`
	InvitedBy             *string    `json:"invited_by,omitempty"`
	InvitationTokenHash   *string    `json:"-"`
	InvitationExpiresAt   *time.Time `json:"-"`
	RefreshTokenHash      *string    `json:"-"`
	RefreshTokenExpiresAt *time.Time `json:"-"`
	TokenVersion          int        `json:"-"`
	IsActive              bool       `json:"is_active"`
	IsOwner               bool       `json:"is_owner"`
	LastLoginAt           *time.Time `json:"last_login_at"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// ProvisionInput holds validated fields for creating an active QA Engineer via CLI.
// Password is never logged or persisted in plaintext.
type ProvisionInput struct {
	Email     string
	FullName  string
	Password  string // #nosec G117 -- transient input struct; never serialized to JSON or logs
	InvitedBy *string
}

// NormalizeEmail trims whitespace, lowercases, and validates an email address.
func NormalizeEmail(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxEmailLen {
		return "", fmt.Errorf("%w: email must be 1..%d characters", ErrInvalidInput, maxEmailLen)
	}
	if strings.ContainsAny(trimmed, " \t\r\n<>") {
		return "", fmt.Errorf("%w: email must be a bare address without display name or spaces", ErrInvalidInput)
	}

	parsed, err := mail.ParseAddress(trimmed)
	if err != nil || parsed.Address != trimmed {
		return "", fmt.Errorf("%w: malformed email address", ErrInvalidInput)
	}

	atIdx := strings.LastIndexByte(trimmed, '@')
	if atIdx <= 0 || atIdx == len(trimmed)-1 || !strings.Contains(trimmed[atIdx+1:], ".") && !strings.HasSuffix(strings.ToLower(trimmed[atIdx+1:]), "local") {
		return "", fmt.Errorf("%w: email domain is invalid", ErrInvalidInput)
	}

	return strings.ToLower(trimmed), nil
}

// NormalizeFullName trims and validates a QA Engineer's full name (2..150 runes/bytes).
func NormalizeFullName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < minFullNameLen || len(trimmed) > maxFullNameLen {
		return "", fmt.Errorf("%w: full_name must be %d..%d characters", ErrInvalidInput, minFullNameLen, maxFullNameLen)
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("%w: full_name contains disallowed control characters", ErrInvalidInput)
	}
	return trimmed, nil
}

// NormalizeUUID validates and lowercases a canonical 36-char UUID string.
func NormalizeUUID(field, raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 36 {
		return "", fmt.Errorf("%w: %s is not a valid UUID", ErrInvalidInput, field)
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return "", fmt.Errorf("%w: %s is not a valid UUID", ErrInvalidInput, field)
			}
		default:
			if !isLowerHex(s[i]) {
				return "", fmt.Errorf("%w: %s is not a valid UUID", ErrInvalidInput, field)
			}
		}
	}
	return s, nil
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}
