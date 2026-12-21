package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func testMasterKeyBase64(t *testing.T) (string, []byte) {
	t.Helper()
	raw := make([]byte, MasterKeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw), raw
}

func TestMasterKeyValidation(t *testing.T) {
	t.Parallel()

	encodedValid, rawValid := testMasterKeyBase64(t)
	decoded, err := DecodeMasterKey(encodedValid)
	if err != nil {
		t.Fatalf("DecodeMasterKey valid: %v", err)
	}
	if !bytes.Equal(decoded, rawValid) {
		t.Fatal("decoded key mismatch")
	}

	vault, err := NewVaultFromBase64("  " + encodedValid + " \n")
	if err != nil || vault == nil {
		t.Fatalf("NewVaultFromBase64 valid failed: %v", err)
	}

	invalidEncoded := []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"placeholder", masterKeyPlaceholder},
		{"not_base64", "!!!invalid-base64!!!"},
		{"16_byte_key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 16))},
		{"24_byte_key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 24))},
		{"31_byte_key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 31))},
		{"33_byte_key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 33))},
		{"all_zero_32_byte", base64.StdEncoding.EncodeToString(make([]byte, 32))},
	}
	for _, tc := range invalidEncoded {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewVaultFromBase64(tc.key); !errors.Is(err, ErrInvalidMasterKey) {
				t.Fatalf("expected ErrInvalidMasterKey for %s, got %v", tc.name, err)
			}
		})
	}

	if _, err := NewVault(make([]byte, 32)); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("expected ErrInvalidMasterKey for raw all-zero key, got %v", err)
	}
	if _, err := NewVault([]byte("short")); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("expected ErrInvalidMasterKey for short raw key, got %v", err)
	}
}

func TestVaultEncryptDecryptNonceAndTamperGuards(t *testing.T) {
	t.Parallel()

	encodedKey, _ := testMasterKeyBase64(t)
	v, err := NewVaultFromBase64(encodedKey)
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}

	aad1 := AADContext{
		Table:     TableTargetAccounts,
		RecordID:  "11111111-1111-1111-1111-111111111111",
		ProjectID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
	}
	secret := "S3ntriqTargetPassword!#2026"

	// Two encryptions of identical plaintext yield distinct nonces and distinct ciphertexts.
	ct1, n1, err := v.EncryptString(secret, aad1)
	if err != nil {
		t.Fatalf("EncryptString(1): %v", err)
	}
	ct2, n2, err := v.EncryptString(secret, aad1)
	if err != nil {
		t.Fatalf("EncryptString(2): %v", err)
	}
	if len(n1) != NonceSize || len(n2) != NonceSize {
		t.Fatalf("expected 12-byte GCM nonces, got %d and %d", len(n1), len(n2))
	}
	if bytes.Equal(n1, n2) {
		t.Fatal("expected distinct random nonces across encryptions")
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected distinct ciphertexts across encryptions")
	}

	// Decrypt recovers exact plaintext.
	got1, err := v.DecryptString(ct1, n1, aad1)
	if err != nil {
		t.Fatalf("DecryptString(1): %v", err)
	}
	if got1 != secret {
		t.Fatalf("decrypted plaintext mismatch: got %q", got1)
	}

	// Modified ciphertext rejected.
	tamperedCT := append([]byte(nil), ct1...)
	tamperedCT[0] ^= 0xFF
	if _, err := v.DecryptString(tamperedCT, n1, aad1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ciphertext, got %v", err)
	}

	// Modified nonce rejected.
	tamperedNonce := append([]byte(nil), n1...)
	tamperedNonce[len(tamperedNonce)-1] ^= 0x01
	if _, err := v.DecryptString(ct1, tamperedNonce, aad1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered nonce, got %v", err)
	}

	// Empty or truncated ciphertext and malformed nonce lengths handled safely.
	invalidCiphertexts := []struct {
		name  string
		ct    []byte
		nonce []byte
	}{
		{"nil_ciphertext", nil, n1},
		{"empty_ciphertext", []byte{}, n1},
		{"tag_only_no_payload", bytes.Repeat([]byte{0xAA}, 16), n1},
		{"short_nonce", ct1, n1[:11]},
		{"long_nonce", ct1, append(append([]byte(nil), n1...), 0x00)},
	}
	for _, tc := range invalidCiphertexts {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := v.Decrypt(tc.ct, tc.nonce, aad1); !errors.Is(err, ErrInvalidCiphertext) {
				t.Fatalf("expected ErrInvalidCiphertext for %s, got %v", tc.name, err)
			}
		})
	}

	// Empty plaintext rejected.
	if _, _, err := v.Encrypt(nil, aad1); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("expected ErrEmptyPlaintext, got %v", err)
	}
}

func TestVaultAADSwapAndForgeryPrevention(t *testing.T) {
	t.Parallel()

	encodedKey, _ := testMasterKeyBase64(t)
	v, err := NewVaultFromBase64(encodedKey)
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}

	baseAAD := AADContext{
		Table:     TableTargetAccounts,
		RecordID:  "11111111-1111-1111-1111-111111111111",
		ProjectID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
	}
	ct, nonce, err := v.EncryptString("github_pat_vault_secret_xyz", baseAAD)
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}

	// 1. Different table rejected (table swap attack).
	if _, err := v.DecryptString(ct, nonce, AADContext{
		Table:     TableProjectTargets,
		RecordID:  baseAAD.RecordID,
		ProjectID: baseAAD.ProjectID,
	}); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on table mismatch, got %v", err)
	}

	// 2. Different record_id rejected (cross-record ciphertext swap).
	if _, err := v.DecryptString(ct, nonce, AADContext{
		Table:     baseAAD.Table,
		RecordID:  "22222222-2222-2222-2222-222222222222",
		ProjectID: baseAAD.ProjectID,
	}); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on record_id swap, got %v", err)
	}

	// 3. Different project_id rejected (cross-project ciphertext swap).
	if _, err := v.DecryptString(ct, nonce, AADContext{
		Table:     baseAAD.Table,
		RecordID:  baseAAD.RecordID,
		ProjectID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
	}); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on project_id swap, got %v", err)
	}

	// 4. Case-insensitive UUID normalization works identically when legitimately representing the same UUID.
	gotUpper, err := v.DecryptString(ct, nonce, AADContext{
		Table:     TableTargetAccounts,
		RecordID:  "11111111-1111-1111-1111-111111111111",
		ProjectID: "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
	})
	if err != nil || gotUpper != "github_pat_vault_secret_xyz" {
		t.Fatalf("expected case-normalized UUID AAD to decrypt, got err=%v", err)
	}

	// 5. Reject unvalidated/forged AAD inputs (delimiters, unknown tables, non-UUIDs, nil project on scoped table).
	forgedContexts := []struct {
		name string
		ctx  AADContext
	}{
		{"unknown_table", AADContext{Table: "users", RecordID: baseAAD.RecordID, ProjectID: baseAAD.ProjectID}},
		{"colon_in_table", AADContext{Table: "target_accounts:extra", RecordID: baseAAD.RecordID, ProjectID: baseAAD.ProjectID}},
		{"colon_in_record", AADContext{Table: TableTargetAccounts, RecordID: baseAAD.RecordID + ":foo", ProjectID: baseAAD.ProjectID}},
		{"colon_in_project", AADContext{Table: TableTargetAccounts, RecordID: baseAAD.RecordID, ProjectID: baseAAD.ProjectID + ":bar"}},
		{"non_uuid_record", AADContext{Table: TableTargetAccounts, RecordID: "not-a-uuid", ProjectID: baseAAD.ProjectID}},
		{"nil_uuid_record", AADContext{Table: TableTargetAccounts, RecordID: GlobalProjectScopeID, ProjectID: baseAAD.ProjectID}},
		{"nil_project_on_scoped_table", AADContext{Table: TableTargetAccounts, RecordID: baseAAD.RecordID, ProjectID: GlobalProjectScopeID}},
		{"whitespace_project", AADContext{Table: TableTargetAccounts, RecordID: baseAAD.RecordID, ProjectID: " "}},
	}
	for _, tc := range forgedContexts {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := v.Encrypt([]byte("abc"), tc.ctx); !errors.Is(err, ErrInvalidAAD) {
				t.Fatalf("expected ErrInvalidAAD on Encrypt(%s), got %v", tc.name, err)
			}
			if _, err := v.Decrypt(ct, nonce, tc.ctx); !errors.Is(err, ErrInvalidAAD) {
				t.Fatalf("expected ErrInvalidAAD on Decrypt(%s), got %v", tc.name, err)
			}
		})
	}

	// GlobalProjectScopeID is accepted exclusively for ai_model_configs.
	aiAAD := AADContext{
		Table:     TableAIModelConfigs,
		RecordID:  "33333333-3333-3333-3333-333333333333",
		ProjectID: GlobalProjectScopeID,
	}
	aiCT, aiNonce, err := v.EncryptString("AIzaSyFakeKeyForTestOnly", aiAAD)
	if err != nil {
		t.Fatalf("EncryptString ai_model_configs: %v", err)
	}
	if gotAI, err := v.DecryptString(aiCT, aiNonce, aiAAD); err != nil || gotAI != "AIzaSyFakeKeyForTestOnly" {
		t.Fatalf("DecryptString ai_model_configs failed: %v", err)
	}
}

func TestVaultNoSecretLeakageInErrorsOrLogs(t *testing.T) {
	t.Parallel()

	encodedKey, _ := testMasterKeyBase64(t)
	v, err := NewVaultFromBase64(encodedKey)
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}

	secret := "UltraSensitivePlaintextToken_998877"
	aad := AADContext{
		Table:     TableProjectTargets,
		RecordID:  "44444444-4444-4444-4444-444444444444",
		ProjectID: "cccccccc-cccc-cccc-cccc-cccccccccccc",
	}
	ct, nonce, err := v.EncryptString(secret, aad)
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("vault_initialized", slog.Any("vault", v))

	// Trigger every error path and ensure neither encodedKey nor secret appears anywhere.
	_, errBadKey := NewVaultFromBase64("BAD_MASTER_KEY_SECRET_LEAK_CHECK")
	_, errTamper := v.Decrypt(ct, nonce, AADContext{
		Table:     TableProjectTargets,
		RecordID:  "55555555-5555-5555-5555-555555555555",
		ProjectID: aad.ProjectID,
	})
	_, errMalformed := v.Decrypt([]byte("short"), []byte("bad"), aad)

	combined := fmt.Sprintf("%s %v %v %v %v %s",
		logBuf.String(), v, errBadKey, errTamper, errMalformed, v.GoString())

	for _, sensitive := range []string{
		encodedKey,
		secret,
		"BAD_MASTER_KEY_SECRET_LEAK_CHECK",
		string(ct),
	} {
		if strings.Contains(combined, sensitive) {
			t.Fatalf("sensitive value %q leaked in error/log output: %s", sensitive, combined)
		}
	}
}
