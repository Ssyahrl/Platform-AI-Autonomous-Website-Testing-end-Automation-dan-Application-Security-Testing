// Package crypto implements SENTRIQ's AES-256-GCM Credential Vault with strict
// Additional Authenticated Data (AAD) binding (`<table>:<record_id>:<project_id>`).
//
// Plaintext secrets, master keys, and ciphertexts are never included in errors,
// string representations, JSON encodings, or logs.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
)

const (
	// MasterKeySize is the required AES-256 key length in bytes.
	MasterKeySize = 32

	// NonceSize is the mandatory 96-bit GCM nonce length in bytes.
	NonceSize = 12

	// TableProjectTargets is the vault table identifier for project target auth configs.
	TableProjectTargets = "project_targets"
	// TableTargetAccounts is the vault table identifier for target website credentials.
	TableTargetAccounts = "target_accounts"
	// TableTestEmailProviders is the vault table identifier for sandbox OTP/email providers.
	TableTestEmailProviders = "test_email_providers"
	// TableAIModelConfigs is the vault table identifier for Cloud AI provider API keys.
	TableAIModelConfigs = "ai_model_configs"
	// TableGitHubConnections is the vault table identifier for user-scoped read-only GitHub credentials.
	TableGitHubConnections = "github_connections"

	// GlobalProjectScopeID is the canonical zero UUID used as project_id in AAD for
	// system-wide ai_model_configs records that are not scoped to a single project.
	GlobalProjectScopeID = "00000000-0000-0000-0000-000000000000"

	masterKeyPlaceholder = "REPLACE_WITH_BASE64_32_BYTE_KEY"
)

var (
	// ErrInvalidMasterKey indicates SENTRIQ_MASTER_KEY is empty, a placeholder, malformed, or not 32 bytes.
	ErrInvalidMasterKey = errors.New("crypto: invalid AES-256 master key (expected non-zero 32-byte base64 key)")
	// ErrInvalidAAD indicates AAD table, record_id, or project_id failed canonical validation.
	ErrInvalidAAD = errors.New("crypto: invalid AAD binding context")
	// ErrEmptyPlaintext indicates an attempt to encrypt an empty secret payload.
	ErrEmptyPlaintext = errors.New("crypto: plaintext payload must not be empty")
	// ErrInvalidCiphertext indicates a malformed nonce or truncated/empty ciphertext.
	ErrInvalidCiphertext = errors.New("crypto: invalid nonce length or malformed ciphertext")
	// ErrDecryptFailed indicates GCM authentication tag verification or AAD binding failed.
	ErrDecryptFailed = errors.New("crypto: credential decryption or authentication failed")

	canonicalUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// AADContext identifies the exact database row and project owning an encrypted secret.
// Serialized unambiguously as `<table>:<record_id>:<project_id>`.
type AADContext struct {
	Table     string
	RecordID  string
	ProjectID string
}

// Vault provides authenticated encryption and decryption of credentials using AES-256-GCM.
type Vault struct {
	gcm      cipher.AEAD
	randRead io.Reader
}

// DecodeMasterKey validates and decodes a base64-encoded 32-byte AES-256 master key.
// Rejects empty values, example placeholders, non-canonical/malformed base64, keys
// whose decoded length is not 32 bytes, and all-zero keys.
func DecodeMasterKey(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" || trimmed == masterKeyPlaceholder {
		return nil, ErrInvalidMasterKey
	}

	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(raw) != MasterKeySize {
		ZeroBytes(raw)
		return nil, ErrInvalidMasterKey
	}

	if isAllZero(raw) {
		ZeroBytes(raw)
		return nil, ErrInvalidMasterKey
	}
	return raw, nil
}

// NewVaultFromBase64 constructs a Vault from a base64-encoded SENTRIQ_MASTER_KEY.
func NewVaultFromBase64(encoded string) (*Vault, error) {
	keyBytes, err := DecodeMasterKey(encoded)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(keyBytes)
	return NewVault(keyBytes)
}

// NewVault constructs a Vault from a raw 32-byte AES-256 key.
func NewVault(masterKey []byte) (*Vault, error) {
	if len(masterKey) != MasterKeySize || isAllZero(masterKey) {
		return nil, ErrInvalidMasterKey
	}

	keyCopy := make([]byte, MasterKeySize)
	copy(keyCopy, masterKey)
	defer ZeroBytes(keyCopy)

	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		return nil, fmt.Errorf("%w: cipher init failed", ErrInvalidMasterKey)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, NonceSize)
	if err != nil {
		return nil, fmt.Errorf("%w: gcm init failed", ErrInvalidMasterKey)
	}

	return &Vault{
		gcm:      gcm,
		randRead: rand.Reader,
	}, nil
}

// String prevents accidental secret leakage when formatted with fmt.
func (v *Vault) String() string {
	return "Vault{aes-256-gcm:[REDACTED]}"
}

// GoString prevents accidental secret leakage with %#v formatting.
func (v *Vault) GoString() string {
	return v.String()
}

// LogValue ensures slog never logs internal state of Vault.
func (v *Vault) LogValue() slog.Value {
	return slog.StringValue("[REDACTED_VAULT]")
}

// BuildAAD strictly validates and canonicalizes `<table>:<record_id>:<project_id>`.
//
// Validation rules guarantee injective encoding and prevent AAD collision or
// forgery attacks:
//   - Table must be one of the approved SENTRIQ vault tables (contains no ':').
//   - RecordID must be a valid non-nil UUID (lowercase hex, 36 chars).
//   - ProjectID must be a valid UUID (non-nil for project-scoped tables; may be
//     GlobalProjectScopeID only for TableAIModelConfigs).
func BuildAAD(ctx AADContext) ([]byte, error) {
	table := strings.TrimSpace(ctx.Table)
	if !isAllowedVaultTable(table) {
		return nil, fmt.Errorf("%w: unsupported vault table", ErrInvalidAAD)
	}

	recordID := strings.ToLower(strings.TrimSpace(ctx.RecordID))
	if !canonicalUUIDPattern.MatchString(recordID) || recordID == GlobalProjectScopeID {
		return nil, fmt.Errorf("%w: record_id must be a valid non-nil UUID", ErrInvalidAAD)
	}

	projectID := strings.ToLower(strings.TrimSpace(ctx.ProjectID))
	if !canonicalUUIDPattern.MatchString(projectID) {
		return nil, fmt.Errorf("%w: project_id must be a valid UUID", ErrInvalidAAD)
	}
	if projectID == GlobalProjectScopeID && table != TableAIModelConfigs && table != TableGitHubConnections {
		return nil, fmt.Errorf("%w: non-global vault table requires a non-nil project_id UUID", ErrInvalidAAD)
	}

	return []byte(table + ":" + recordID + ":" + projectID), nil
}

// Encrypt seals non-empty plaintext using AES-256-GCM with a fresh random 96-bit
// nonce and strict AAD binding.
func (v *Vault) Encrypt(plaintext []byte, aadCtx AADContext) ([]byte, []byte, error) {
	if v == nil || v.gcm == nil {
		return nil, nil, ErrInvalidMasterKey
	}
	if len(plaintext) == 0 {
		return nil, nil, ErrEmptyPlaintext
	}

	aad, err := BuildAAD(aadCtx)
	if err != nil {
		return nil, nil, err
	}

	nonce := make([]byte, NonceSize)
	reader := v.randRead
	if reader == nil {
		reader = rand.Reader
	}
	if _, err := io.ReadFull(reader, nonce); err != nil {
		return nil, nil, errors.New("crypto: failed to generate random GCM nonce")
	}

	ciphertext := v.gcm.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// Decrypt verifies the 96-bit nonce, AAD binding, and GCM authentication tag before
// returning plaintext bytes. Returned errors never reveal sensitive data.
func (v *Vault) Decrypt(ciphertext, nonce []byte, aadCtx AADContext) ([]byte, error) {
	if v == nil || v.gcm == nil {
		return nil, ErrInvalidMasterKey
	}
	if len(nonce) != NonceSize || len(ciphertext) <= v.gcm.Overhead() {
		return nil, ErrInvalidCiphertext
	}

	aad, err := BuildAAD(aadCtx)
	if err != nil {
		return nil, err
	}

	plaintext, err := v.gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// EncryptString encrypts a non-empty UTF-8 string secret using Encrypt.
func (v *Vault) EncryptString(secret string, aadCtx AADContext) ([]byte, []byte, error) {
	buf := []byte(secret)
	defer ZeroBytes(buf)
	return v.Encrypt(buf, aadCtx)
}

// DecryptString decrypts ciphertext into a UTF-8 string and wipes the intermediate byte slice.
func (v *Vault) DecryptString(ciphertext, nonce []byte, aadCtx AADContext) (string, error) {
	plain, err := v.Decrypt(ciphertext, nonce, aadCtx)
	if err != nil {
		return "", err
	}
	defer ZeroBytes(plain)
	return string(plain), nil
}

// ZeroBytes overwrites sensitive byte slices in memory when no longer needed.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func isAllowedVaultTable(table string) bool {
	switch table {
	case TableProjectTargets, TableTargetAccounts, TableTestEmailProviders, TableAIModelConfigs, TableGitHubConnections:
		return true
	default:
		return false
	}
}

func isAllZero(b []byte) bool {
	zeros := make([]byte, len(b))
	return subtle.ConstantTimeCompare(b, zeros) == 1
}
