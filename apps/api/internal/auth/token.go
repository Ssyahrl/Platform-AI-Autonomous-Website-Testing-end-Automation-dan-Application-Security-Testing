package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// AccessTokenTTL is the lifetime of short-lived access JWTs (15 minutes).
	AccessTokenTTL = 15 * time.Minute
	// AccessTokenTTLSeconds is AccessTokenTTL in seconds (900), returned in LoginResponse.expires_in.
	AccessTokenTTLSeconds = 900
	// RefreshTokenTTL is the lifetime of rotating opaque refresh tokens (7 days).
	RefreshTokenTTL = 7 * 24 * time.Hour

	// JWTIssuer identifies tokens minted by the SENTRIQ Control Plane.
	JWTIssuer = "sentriq-control-plane"
	// MinJWTSecretLen is the minimum permitted byte length for HMAC-SHA256 signing keys.
	MinJWTSecretLen = 32

	requiredRole = "qa_engineer"
)

var (
	// ErrInvalidJWTSecret indicates the configured JWT secret is shorter than MinJWTSecretLen.
	ErrInvalidJWTSecret = fmt.Errorf("auth: JWT secret must be at least %d bytes", MinJWTSecretLen)
	// ErrInvalidToken indicates an access JWT or refresh token is malformed, unsigned, or invalid.
	ErrInvalidToken = errors.New("auth: invalid authentication token")
	// ErrTokenExpired indicates a token has passed its expiration timestamp.
	ErrTokenExpired = errors.New("auth: authentication token has expired")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// AccessClaims defines the verified payload inside a SENTRIQ HS256 access JWT.
type AccessClaims struct {
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	Role         string `json:"role"`
	TokenVersion int    `json:"tv"`
	JWTID        string `json:"jti"`
	IssuedAt     int64  `json:"iat"`
	ExpiresAt    int64  `json:"exp"`
}

// TokenManager mints and verifies HS256 access JWTs with strict algorithm pinning.
type TokenManager struct {
	secret []byte
}

// NewTokenManager constructs a TokenManager using a copy of secret.
func NewTokenManager(secret []byte) (*TokenManager, error) {
	if len(secret) < MinJWTSecretLen {
		return nil, ErrInvalidJWTSecret
	}
	keyCopy := make([]byte, len(secret))
	copy(keyCopy, secret)
	return &TokenManager{secret: keyCopy}, nil
}

// MintAccessToken creates a signed 15-minute HS256 access JWT for a qa_engineer user.
func (m *TokenManager) MintAccessToken(userID, role string, tokenVersion int, now time.Time) (string, error) {
	if strings.TrimSpace(userID) == "" || role != requiredRole || tokenVersion < 1 {
		return "", ErrInvalidToken
	}

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", fmt.Errorf("auth: generate jti: %w", err)
	}

	utcNow := now.UTC()
	headerBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", fmt.Errorf("auth: encode jwt header: %w", err)
	}

	claims := AccessClaims{
		Issuer:       JWTIssuer,
		Subject:      strings.ToLower(strings.TrimSpace(userID)),
		Role:         role,
		TokenVersion: tokenVersion,
		JWTID:        hex.EncodeToString(jtiBytes),
		IssuedAt:     utcNow.Unix(),
		ExpiresAt:    utcNow.Add(AccessTokenTTL).Unix(),
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("auth: encode jwt claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := m.signHS256(signingInput)

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseAndVerifyAccessToken validates an HS256 JWT's structure, pinned algorithm,
// constant-time HMAC signature, issuer, role, token_version, and expiration against now.
func (m *TokenManager) ParseAndVerifyAccessToken(rawToken string, now time.Time) (AccessClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return AccessClaims{}, ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return AccessClaims{}, ErrInvalidToken
	}

	var hdr jwtHeader
	hdrDec := json.NewDecoder(bytes.NewReader(headerBytes))
	hdrDec.DisallowUnknownFields()
	if err := hdrDec.Decode(&hdr); err != nil || hdrDec.More() {
		return AccessClaims{}, ErrInvalidToken
	}
	if hdr.Alg != "HS256" || hdr.Typ != "JWT" {
		return AccessClaims{}, ErrInvalidToken
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return AccessClaims{}, ErrInvalidToken
	}
	expectedSig := m.signHS256(parts[0] + "." + parts[1])
	if subtle.ConstantTimeCompare(gotSig, expectedSig) != 1 {
		return AccessClaims{}, ErrInvalidToken
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AccessClaims{}, ErrInvalidToken
	}

	var claims AccessClaims
	claimsDec := json.NewDecoder(bytes.NewReader(claimsBytes))
	claimsDec.DisallowUnknownFields()
	if err := claimsDec.Decode(&claims); err != nil || claimsDec.More() {
		return AccessClaims{}, ErrInvalidToken
	}

	if claims.Issuer != JWTIssuer ||
		claims.Role != requiredRole ||
		claims.TokenVersion < 1 ||
		len(claims.Subject) != 36 ||
		claims.JWTID == "" ||
		claims.ExpiresAt <= 0 {
		return AccessClaims{}, ErrInvalidToken
	}

	if now.UTC().Unix() >= claims.ExpiresAt {
		return AccessClaims{}, ErrTokenExpired
	}

	return claims, nil
}

func (m *TokenManager) signHS256(signingInput string) []byte {
	mac := hmac.New(sha256.New, m.secret)
	_, _ = mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}

// GenerateRefreshToken generates a cryptographically random 32-byte opaque
// refresh token and its 64-character lowercase SHA-256 hex digest for DB storage.
func GenerateRefreshToken() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("auth: generate opaque refresh token: %w", err)
	}
	rawToken := "srt_" + base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, HashOpaqueToken(rawToken), nil
}

// HashOpaqueToken computes the lowercase 64-character SHA-256 hex digest of rawToken.
func HashOpaqueToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}
