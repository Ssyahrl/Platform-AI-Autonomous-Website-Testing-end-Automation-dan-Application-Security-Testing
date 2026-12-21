package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	secret := "Correct-Horse-Battery-Staple-2026!"

	hash1, err := HashPassword(secret)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash1, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC prefix: %s", hash1)
	}
	if strings.Contains(hash1, secret) {
		t.Fatal("encoded hash must never contain plaintext password")
	}

	// Unique random salt per call must produce distinct hashes.
	hash2, err := HashPassword(secret)
	if err != nil {
		t.Fatalf("HashPassword second call: %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("expected distinct salts/hashes across two HashPassword calls")
	}

	ok, err := VerifyPassword(secret, hash1)
	if err != nil || !ok {
		t.Fatalf("expected VerifyPassword match=true err=nil, got match=%v err=%v", ok, err)
	}

	okWrong, err := VerifyPassword("Wrong-Horse-Battery-Staple-2026!", hash1)
	if err != nil || okWrong {
		t.Fatalf("expected VerifyPassword match=false err=nil for wrong password, got match=%v err=%v", okWrong, err)
	}
}

func TestPasswordValidationBounds(t *testing.T) {
	if _, err := HashPassword("short123"); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("expected ErrPasswordTooShort, got %v", err)
	}
	if _, err := HashPassword(strings.Repeat("a", MaxPasswordLength+1)); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong, got %v", err)
	}
	if _, err := HashPassword("            "); !errors.Is(err, ErrPasswordInvalidChar) {
		t.Fatalf("expected ErrPasswordInvalidChar for blank whitespace, got %v", err)
	}
	if _, err := HashPassword("validlength\x00withnul"); !errors.Is(err, ErrPasswordInvalidChar) {
		t.Fatalf("expected ErrPasswordInvalidChar for NUL byte, got %v", err)
	}
}

func TestVerifyPasswordRejectsMalformedPHC(t *testing.T) {
	badHashes := []string{
		"",
		"plaintext",
		"$bcrypt$v=19$m=65536,t=3,p=2$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=18$m=65536,t=3,p=2$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=19$m=99999999,t=3,p=2$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=19$m=65536,t=3,p=2,extra=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!notbase64!!!$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}

	for _, bh := range badHashes {
		ok, err := VerifyPassword("ValidCandidatePassword123!", bh)
		if ok || !errors.Is(err, ErrInvalidHashFormat) {
			t.Fatalf("expected ErrInvalidHashFormat for %q, got ok=%v err=%v", bh, ok, err)
		}
	}
}
