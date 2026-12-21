package auth

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTokenManagerMintVerifyAndTamperRejection(t *testing.T) {
	if _, err := NewTokenManager([]byte("short-key")); !errors.Is(err, ErrInvalidJWTSecret) {
		t.Fatalf("expected ErrInvalidJWTSecret, got %v", err)
	}

	mgr, err := NewTokenManager([]byte("0123456789abcdef0123456789abcdef-unit-test-key"))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}

	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	userID := "11111111-1111-4111-8111-111111111111"

	jwtStr, err := mgr.MintAccessToken(userID, "qa_engineer", 2, now)
	if err != nil {
		t.Fatalf("MintAccessToken: %v", err)
	}

	claims, err := mgr.ParseAndVerifyAccessToken(jwtStr, now.Add(14*time.Minute+59*time.Second))
	if err != nil {
		t.Fatalf("ParseAndVerifyAccessToken valid: %v", err)
	}
	if claims.Subject != userID || claims.Role != "qa_engineer" || claims.TokenVersion != 2 {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.ExpiresAt-claims.IssuedAt != AccessTokenTTLSeconds {
		t.Fatalf("expected 900s TTL, got %d", claims.ExpiresAt-claims.IssuedAt)
	}

	// Expired at exact 15m boundary.
	if _, err := mgr.ParseAndVerifyAccessToken(jwtStr, now.Add(AccessTokenTTL)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired at 15m boundary, got %v", err)
	}

	// Wrong signing key.
	otherMgr, err := NewTokenManager([]byte("fedcba9876543210fedcba9876543210-different-key"))
	if err != nil {
		t.Fatalf("otherMgr: %v", err)
	}
	if _, err := otherMgr.ParseAndVerifyAccessToken(jwtStr, now); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for wrong secret, got %v", err)
	}

	// Reject "alg":"none" confusion attack.
	parts := strings.Split(jwtStr, ".")
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	forgedNone := noneHdr + "." + parts[1] + "." + parts[2]
	if _, err := mgr.ParseAndVerifyAccessToken(forgedNone, now); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for alg=none forgery, got %v", err)
	}
}

func TestOpaqueRefreshTokenGeneration(t *testing.T) {
	raw1, hash1, err := GenerateRefreshToken()
	if err != nil {
		t.Fatalf("GenerateRefreshToken 1: %v", err)
	}
	raw2, hash2, err := GenerateRefreshToken()
	if err != nil {
		t.Fatalf("GenerateRefreshToken 2: %v", err)
	}
	if raw1 == raw2 || hash1 == hash2 {
		t.Fatal("expected unique opaque refresh tokens across calls")
	}
	if !strings.HasPrefix(raw1, "srt_") || len(hash1) != 64 {
		t.Fatalf("unexpected refresh token or hash format: raw=%q len(hash)=%d", raw1, len(hash1))
	}
	if HashOpaqueToken(raw1) != hash1 {
		t.Fatal("HashOpaqueToken mismatch")
	}
}

func TestLoginRateLimiterWindowAndReset(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	limiter := NewLoginRateLimiter(5, 15*time.Minute)
	limiter.WithClock(func() time.Time { return now })

	ip := "127.0.0.1:49152"
	email := "QA@Sentriq.Local"

	// 5 failures allowed before lockout triggers.
	for i := 1; i <= 5; i++ {
		allowed, _ := limiter.Check(ip, email)
		if !allowed {
			t.Fatalf("expected attempt %d to be allowed before 5 failures", i)
		}
		count := limiter.RecordFailure(ip, email)
		if count != i {
			t.Fatalf("expected failure count %d, got %d", i, count)
		}
	}

	// 6th attempt (same IP on different ephemeral port, mixed-case email) must be blocked.
	allowed, retryAfter := limiter.Check("127.0.0.1:55555", "qa@sentriq.local")
	if allowed || retryAfter <= 0 {
		t.Fatalf("expected blocked after 5 failures, got allowed=%v retryAfter=%s", allowed, retryAfter)
	}

	// Different email from same IP remains allowed.
	if okOther, _ := limiter.Check(ip, "other@sentriq.local"); !okOther {
		t.Fatal("expected distinct email to remain unaffected by rate limit")
	}

	// Advancing clock past 15-minute window lifts lockout automatically.
	now = now.Add(15*time.Minute + time.Second)
	if okExpired, _ := limiter.Check(ip, email); !okExpired {
		t.Fatal("expected lockout to expire after 15m window")
	}

	// Reset clears failures before reaching cap.
	limiter.RecordFailure(ip, email)
	limiter.RecordFailure(ip, email)
	limiter.Reset(ip, email)
	if count := limiter.RecordFailure(ip, email); count != 1 {
		t.Fatalf("expected failure count 1 after Reset, got %d", count)
	}
}
