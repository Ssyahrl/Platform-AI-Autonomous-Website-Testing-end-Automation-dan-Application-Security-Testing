// Package planhash implements RFC 8785 JSON Canonicalization Scheme (JCS)
// and deterministic SHA-256 execution plan hashing for SENTRIQ approvals.
package planhash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
)

var (
	// ErrEmptyJSON indicates an empty or whitespace-only JSON input was provided.
	ErrEmptyJSON = errors.New("planhash: JSON payload must not be empty")
	// ErrInvalidUTF8 indicates input bytes are not valid UTF-8 as required by RFC 8785.
	ErrInvalidUTF8 = errors.New("planhash: JSON payload must be valid UTF-8")
	// ErrInvalidJSON indicates input could not be parsed or canonicalized per RFC 8785.
	ErrInvalidJSON = errors.New("planhash: invalid JSON payload")
	// ErrInvalidSnapshot indicates required plan snapshot identifiers or enums are missing/invalid.
	ErrInvalidSnapshot = errors.New("planhash: invalid plan snapshot")
)

// Canonicalize transforms valid UTF-8 JSON bytes into byte-deterministic RFC 8785 (JCS) form
// using the github.com/gowebpki/jcs reference implementation.
func Canonicalize(rawJSON []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return nil, ErrEmptyJSON
	}
	if !utf8.Valid(trimmed) {
		return nil, ErrInvalidUTF8
	}

	// Reject malformed/trailing JSON upfront because RFC 8785 strictly requires a single valid JSON value.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var probe any
	if err := dec.Decode(&probe); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing JSON tokens are not allowed", ErrInvalidJSON)
	}

	canonical, err := jcs.Transform(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return canonical, nil
}

// HashJSON canonicalizes rawJSON per RFC 8785 and returns the lowercase 64-character SHA-256 hex digest.
func HashJSON(rawJSON []byte) (string, error) {
	canonical, err := Canonicalize(rawJSON)
	if err != nil {
		return "", err
	}
	return DigestSHA256Hex(canonical), nil
}

// CanonicalizeValue marshals an arbitrary Go JSON-compatible value without HTML escaping
// and transforms it into RFC 8785 canonical JSON.
func CanonicalizeValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("%w: marshal value: %v", ErrInvalidJSON, err)
	}
	raw := bytes.TrimSpace(buf.Bytes())
	return Canonicalize(raw)
}

// HashValue serializes v per RFC 8785 and returns both the canonical JSON bytes and the 64-hex SHA-256 digest.
func HashValue(v any) ([]byte, string, error) {
	canonical, err := CanonicalizeValue(v)
	if err != nil {
		return nil, "", err
	}
	return canonical, DigestSHA256Hex(canonical), nil
}

// DigestSHA256Hex computes the 64-character lowercase hexadecimal SHA-256 digest of data.
func DigestSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// IsValidSHA256Hex reports whether s is a canonical 64-character lowercase hexadecimal SHA-256 string.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// EqualHash performs case-strict equality verification on canonical 64-char SHA-256 hex digests.
func EqualHash(a, b string) bool {
	return IsValidSHA256Hex(a) && IsValidSHA256Hex(b) && a == b
}
