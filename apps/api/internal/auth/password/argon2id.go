// Package password provides Argon2id password hashing and constant-time
// verification primitives for SENTRIQ QA Engineer accounts (NFR-002, ADR-012).
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	// MinLoginLength is the minimum password length accepted on login (OpenAPI LoginRequest minLength=8).
	MinLoginLength = 8
	// MinNewLength is the minimum password length required when creating/setting a password.
	MinNewLength = 12
	// MaxLength is the maximum permitted password length (OpenAPI maxLength=128).
	MaxLength = 128

	maxAllowedArgonMemoryKiB = 512 * 1024
	maxAllowedArgonTime      = 32
)

var (
	// ErrTooShort indicates a new password has fewer than MinNewLength bytes.
	ErrTooShort = fmt.Errorf("password: password must be at least %d characters", MinNewLength)
	// ErrTooLong indicates a password exceeds MaxLength bytes.
	ErrTooLong = fmt.Errorf("password: password must not exceed %d characters", MaxLength)
	// ErrInvalidChar indicates a password contains disallowed NUL bytes or is blank whitespace.
	ErrInvalidChar = errors.New("password: password must not be blank or contain NUL bytes")
	// ErrInvalidHashFormat indicates an encoded password hash is not a valid Argon2id PHC string.
	ErrInvalidHashFormat = errors.New("password: invalid argon2id PHC hash format")
)

// Params defines tunable Argon2id cost parameters.
type Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultParams returns SENTRIQ's locked Argon2id parameters
// (m=65536 KiB / 64 MiB, t=3, p=2, salt=16B, key=32B).
func DefaultParams() Params {
	return Params{
		MemoryKiB:   64 * 1024,
		Iterations:  3,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}
}

// ValidateNew enforces length and character safety rules for newly provisioned passwords.
func ValidateNew(raw string) error {
	if strings.ContainsRune(raw, '\x00') || strings.TrimSpace(raw) == "" {
		return ErrInvalidChar
	}
	if len(raw) < MinNewLength {
		return ErrTooShort
	}
	if len(raw) > MaxLength {
		return ErrTooLong
	}
	return nil
}

// Hash validates raw and returns a PHC-formatted Argon2id hash using DefaultParams.
func Hash(raw string) (string, error) {
	return HashWithParams(raw, DefaultParams())
}

// HashWithParams validates raw and computes an Argon2id PHC string using params.
func HashWithParams(raw string, params Params) (string, error) {
	if err := ValidateNew(raw); err != nil {
		return "", err
	}
	if err := validateParams(params); err != nil {
		return "", err
	}

	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: generate argon2id salt: %w", err)
	}

	derivedKey := argon2.IDKey(
		[]byte(raw),
		salt,
		params.Iterations,
		params.MemoryKiB,
		params.Parallelism,
		params.KeyLength,
	)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(derivedKey)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.MemoryKiB,
		params.Iterations,
		params.Parallelism,
		b64Salt,
		b64Key,
	), nil
}

// Verify checks candidate against a PHC-encoded Argon2id hash in constant time.
func Verify(candidate, encodedHash string) (bool, error) {
	params, salt, expectedKey, err := parsePHC(encodedHash)
	if err != nil {
		return false, err
	}
	if len(candidate) == 0 || len(candidate) > MaxLength || strings.ContainsRune(candidate, '\x00') {
		dummyInput := []byte("invalid-length-placeholder")
		_ = argon2.IDKey(dummyInput, salt, params.Iterations, params.MemoryKiB, params.Parallelism, params.KeyLength)
		return false, nil
	}

	computedKey := argon2.IDKey(
		[]byte(candidate),
		salt,
		params.Iterations,
		params.MemoryKiB,
		params.Parallelism,
		params.KeyLength,
	)
	return subtle.ConstantTimeCompare(expectedKey, computedKey) == 1, nil
}

var (
	dummyOnce sync.Once
	dummyPHC  string
)

// WarmDummy initializes the synthetic Argon2id hash used for timing equalization.
func WarmDummy() string {
	dummyOnce.Do(func() {
		buf := make([]byte, 16)
		_, _ = rand.Read(buf)
		h, err := Hash("dummy-timing-" + hex.EncodeToString(buf))
		if err != nil {
			p := DefaultParams()
			salt := make([]byte, p.SaltLength)
			key := argon2.IDKey([]byte("dummy-fallback-argon2id"), salt, p.Iterations, p.MemoryKiB, p.Parallelism, p.KeyLength)
			h = fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
				argon2.Version, p.MemoryKiB, p.Iterations, p.Parallelism,
				base64.RawStdEncoding.EncodeToString(salt),
				base64.RawStdEncoding.EncodeToString(key))
		}
		dummyPHC = h
	})
	return dummyPHC
}

// VerifyDummy performs a full 64 MiB Argon2id verification against an internal
// synthetic hash to prevent user-enumeration timing leakage.
func VerifyDummy(candidate string) {
	_, _ = Verify(candidate, WarmDummy())
}

func validateParams(p Params) error {
	if p.MemoryKiB < 8*1024 || p.MemoryKiB > maxAllowedArgonMemoryKiB {
		return fmt.Errorf("%w: memory %d KiB out of allowed range", ErrInvalidHashFormat, p.MemoryKiB)
	}
	if p.Iterations < 1 || p.Iterations > maxAllowedArgonTime {
		return fmt.Errorf("%w: iterations %d out of allowed range", ErrInvalidHashFormat, p.Iterations)
	}
	if p.Parallelism < 1 {
		return fmt.Errorf("%w: parallelism must be >= 1", ErrInvalidHashFormat)
	}
	if p.SaltLength < 16 || p.SaltLength > 64 {
		return fmt.Errorf("%w: salt length %d out of allowed range", ErrInvalidHashFormat, p.SaltLength)
	}
	if p.KeyLength < 16 || p.KeyLength > 64 {
		return fmt.Errorf("%w: key length %d out of allowed range", ErrInvalidHashFormat, p.KeyLength)
	}
	return nil
}

func parsePHC(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}

	var (
		mem  uint32
		iter uint32
		par  uint8
	)
	n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &iter, &par)
	if err != nil || n != 3 {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}
	if parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", mem, iter, par) {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}
	if len(salt) > 64 || len(key) > 64 {
		return Params{}, nil, nil, ErrInvalidHashFormat
	}

	params := Params{
		MemoryKiB:   mem,
		Iterations:  iter,
		Parallelism: par,
		SaltLength:  uint32(len(salt)), // #nosec G115 -- bounded to <= 64 above
		KeyLength:   uint32(len(key)),  // #nosec G115 -- bounded to <= 64 above
	}
	if err := validateParams(params); err != nil {
		return Params{}, nil, nil, err
	}
	return params, salt, key, nil
}
