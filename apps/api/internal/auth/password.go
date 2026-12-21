// Package auth provides authentication tokens, rate limiting, and session
// orchestration for SENTRIQ QA Engineer accounts.
package auth

import (
	"github.com/sentriq/sentriq/apps/api/internal/auth/password"
)

const (
	// MinLoginPasswordLength is the minimum password length accepted on login (8 chars).
	MinLoginPasswordLength = password.MinLoginLength
	// MinPasswordLength is the minimum password length required when creating a password (12 chars).
	MinPasswordLength = password.MinNewLength
	// MaxPasswordLength is the maximum permitted password length (128 chars).
	MaxPasswordLength = password.MaxLength
)

var (
	// ErrPasswordTooShort re-exports password.ErrTooShort.
	ErrPasswordTooShort = password.ErrTooShort
	// ErrPasswordTooLong re-exports password.ErrTooLong.
	ErrPasswordTooLong = password.ErrTooLong
	// ErrPasswordInvalidChar re-exports password.ErrInvalidChar.
	ErrPasswordInvalidChar = password.ErrInvalidChar
	// ErrInvalidHashFormat re-exports password.ErrInvalidHashFormat.
	ErrInvalidHashFormat = password.ErrInvalidHashFormat
)

// Argon2Params aliases password.Params.
type Argon2Params = password.Params

// DefaultArgon2Params returns SENTRIQ's locked Argon2id cost parameters.
func DefaultArgon2Params() Argon2Params {
	return password.DefaultParams()
}

// ValidateNewPassword enforces length and character rules for new QA Engineer passwords.
func ValidateNewPassword(raw string) error {
	return password.ValidateNew(raw)
}

// HashPassword computes a PHC-formatted Argon2id hash using DefaultArgon2Params.
func HashPassword(raw string) (string, error) {
	return password.Hash(raw)
}

// HashPasswordWithParams computes a PHC-formatted Argon2id hash using params.
func HashPasswordWithParams(raw string, params Argon2Params) (string, error) {
	return password.HashWithParams(raw, params)
}

// VerifyPassword checks candidate against a PHC-encoded Argon2id hash in constant time.
func VerifyPassword(candidate, encodedHash string) (bool, error) {
	return password.Verify(candidate, encodedHash)
}

// VerifyDummyPassword performs a full 64 MiB Argon2id verification against an
// internal synthetic hash to equalize response latency on unknown/inactive users.
func VerifyDummyPassword(candidate string) {
	password.VerifyDummy(candidate)
}

func getDummyPHCHash() string {
	return password.WarmDummy()
}
