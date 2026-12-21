package targetaccount

import (
	"errors"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

func TestMaskSecretAndSanitizeErrorMessage(t *testing.T) {
	t.Parallel()

	if got := MaskSecret("short"); got != "********" {
		t.Fatalf("MaskSecret(short) = %q, want ********", got)
	}
	if got := MaskSecret("mailpit_token_9876"); got != "****9876" {
		t.Fatalf("MaskSecret(long) = %q, want ****9876", got)
	}

	secretVal := "custom-secret-value-42"
	bearerTok := "sk-live-abcdef1234567890"
	rawErr := "upstream failed with Authorization: Bearer " + bearerTok + " and token=" + secretVal + "\nnewline"
	clean := SanitizeErrorMessage(rawErr, secretVal)
	if strings.Contains(clean, secretVal) || strings.Contains(clean, bearerTok) || strings.Contains(clean, "\n") {
		t.Fatalf("SanitizeErrorMessage leaked secret or control char: %q", clean)
	}
}

func TestValidationHelpersAndRedaction(t *testing.T) {
	t.Parallel()

	secretPw := "TargetAccountPass#123"
	in := CreateAccountInput{
		AccountLabel: "buyer_01",
		Email:        "buyer@example.test",
		Password:     secretPw,
	}
	if strings.Contains(in.String(), secretPw) {
		t.Fatal("CreateAccountInput.String leaked password")
	}

	if _, err := NormalizeLabel("a"); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for 1-char label, got %v", err)
	}
	if err := ValidateTargetPassword(""); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for empty password, got %v", err)
	}
	if !IsValidEmailProviderKind(ProviderMailpit) || IsValidEmailProviderKind("gmail") {
		t.Fatal("unexpected IsValidEmailProviderKind result")
	}
	if got := buildEmailProviderProbeURL(ProviderMailpit, "http://mailpit.lab:8025/"); got != "http://mailpit.lab:8025/api/v1/info" {
		t.Fatalf("unexpected mailpit probe url: %q", got)
	}
	if got := buildEmailProviderProbeURL(ProviderMailhog, "http://mailhog.lab:8025"); got != "http://mailhog.lab:8025/api/v2/messages?limit=1" {
		t.Fatalf("unexpected mailhog probe url: %q", got)
	}

	if _, err := NewRepository(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewRepository(nil) = %v, want ErrNilDB", err)
	}
	if _, err := NewService(nil, &Repository{}, nil, nil, nil, nil, ssrf.IPPolicy{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("NewService(nil DB) = %v, want ErrNilDB", err)
	}
}
