package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGenerateInvitationTokenFormatAndDigest(t *testing.T) {
	t.Parallel()

	if InvitationTTL != 24*time.Hour {
		t.Fatalf("expected InvitationTTL to be 24h, got %s", InvitationTTL)
	}

	raw1, hash1, err := GenerateInvitationToken()
	if err != nil {
		t.Fatalf("GenerateInvitationToken(1): %v", err)
	}
	raw2, hash2, err := GenerateInvitationToken()
	if err != nil {
		t.Fatalf("GenerateInvitationToken(2): %v", err)
	}

	if !strings.HasPrefix(raw1, "inv_") {
		t.Fatalf("expected inv_ prefix, got %q", raw1)
	}
	if len(raw1) < MinInvitationTokenLength {
		t.Fatalf("expected token len >= %d, got %d", MinInvitationTokenLength, len(raw1))
	}
	if len(hash1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got len %d", len(hash1))
	}
	if hash1 != HashOpaqueToken(raw1) {
		t.Fatalf("HashOpaqueToken mismatch for raw invitation token")
	}
	if raw1 == raw2 || hash1 == hash2 {
		t.Fatalf("expected unique random tokens across calls")
	}
}

func TestValidateCreateInvitationInput(t *testing.T) {
	t.Parallel()

	email, name, err := ValidateCreateInvitationInput("  Alice.QA@Sentriq.Local ", "  Alice Wijaya  ")
	if err != nil {
		t.Fatalf("expected valid input, got %v", err)
	}
	if email != "alice.qa@sentriq.local" {
		t.Fatalf("expected normalized email, got %q", email)
	}
	if name != "Alice Wijaya" {
		t.Fatalf("expected trimmed name, got %q", name)
	}

	invalidCases := []struct {
		name     string
		email    string
		fullName string
	}{
		{"empty_email", "", "Alice Wijaya"},
		{"bad_email", "not-an-email", "Alice Wijaya"},
		{"short_name", "bob@sentriq.local", "A"},
		{"long_name", "bob@sentriq.local", strings.Repeat("a", 151)},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ValidateCreateInvitationInput(tc.email, tc.fullName)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestValidateAcceptInvitationInput(t *testing.T) {
	t.Parallel()

	validPass := strings.Repeat("S3ntriqPass!", 2)
	tok, err := ValidateAcceptInvitationInput("  inv_validtoken_1234567890 ", validPass)
	if err != nil {
		t.Fatalf("expected valid accept input, got %v", err)
	}
	if tok != "inv_validtoken_1234567890" {
		t.Fatalf("expected trimmed token, got %q", tok)
	}

	invalidCases := []struct {
		name     string
		token    string
		password string
	}{
		{"short_token", "inv_short", validPass},
		{"whitespace_in_token", "inv_token with spaces 1234", validPass},
		{"too_long_token", strings.Repeat("a", MaxInvitationTokenLength+1), validPass},
		{"short_password", "inv_validtoken_1234567890", "Short123!"},
		{"too_long_password", "inv_validtoken_1234567890", strings.Repeat("X", 129)},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateAcceptInvitationInput(tc.token, tc.password)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation for %s, got %v", tc.name, err)
			}
		})
	}
}
