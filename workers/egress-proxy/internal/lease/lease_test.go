package lease

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
)

func TestStoreRegisterAuthenticateRevokeAndConcurrency(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	store := NewStore(pol, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	execID := "55555555-5555-4555-8555-555555555555"
	token := "proxy-ephemeral-secret-token-123456"

	sum, err := store.Register(RegisterRequest{
		ExecutionID:       execID,
		Token:             token,
		AllowedHosts:      []string{"example.com", "api.example.com:8443"},
		IncludePaths:      []string{"/api/*", "/"},
		ExcludePaths:      []string{"/api/admin/*", "/logout"},
		AllowedMethods:    []string{"GET", "POST"},
		MaxRequestsPerSec: 5,
		TTLSeconds:        300,
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if sum.TargetContacted || sum.Revoked {
		t.Fatalf("unexpected initial summary: %+v", sum)
	}

	// Valid Basic auth succeeds.
	hdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(execID+":"+token))
	parsedID, parsedTok, ok := ParseProxyAuthorization(hdr)
	if !ok || parsedID != execID || parsedTok != token {
		t.Fatalf("ParseProxyAuthorization failed: ok=%v id=%q", ok, parsedID)
	}
	entry, err := store.Authenticate(parsedID, parsedTok)
	if err != nil {
		t.Fatalf("Authenticate valid: %v", err)
	}

	// Wrong token rejected.
	if _, err := store.Authenticate(execID, "wrong-secret-token-000000"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token err = %v, want ErrUnauthorized", err)
	}

	// Scope checks: allowed vs excluded vs outside host vs forbidden method.
	uOK, _ := url.Parse("http://example.com/api/items")
	if _, err := store.CheckHTTPRequest(entry, "GET", uOK); err != nil {
		t.Fatalf("CheckHTTPRequest allowed failed: %v", err)
	}
	uExc, _ := url.Parse("http://example.com/api/admin/users")
	if _, err := store.CheckHTTPRequest(entry, "GET", uExc); !errors.Is(err, ErrForbidden) {
		t.Fatalf("excluded path err = %v, want ErrForbidden", err)
	}
	uOut, _ := url.Parse("http://evil.com/api/items")
	if _, err := store.CheckHTTPRequest(entry, "GET", uOut); !errors.Is(err, ErrForbidden) {
		t.Fatalf("outside host err = %v, want ErrForbidden", err)
	}
	if _, err := store.CheckHTTPRequest(entry, "DELETE", uOK); !errors.Is(err, ErrForbidden) {
		t.Fatalf("forbidden method err = %v, want ErrForbidden", err)
	}
	// CONNECT port check: api.example.com:8443 allowed, api.example.com:443 rejected.
	if _, _, err := store.CheckConnectRequest(entry, "api.example.com:8443"); err != nil {
		t.Fatalf("CheckConnectRequest allowed failed: %v", err)
	}
	if _, _, err := store.CheckConnectRequest(entry, "api.example.com:443"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("CONNECT wrong port err = %v, want ErrForbidden", err)
	}

	// Concurrent EnsureContacted executes callback exactly once.
	var calls atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := entry.EnsureContacted(context.Background(), func(context.Context) error {
				calls.Add(1)
				time.Sleep(5 * time.Millisecond)
				return nil
			}); err != nil {
				t.Errorf("EnsureContacted: %v", err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 || !entry.IsContacted() {
		t.Fatalf("expected single contact call, got %d contacted=%v", calls.Load(), entry.IsContacted())
	}

	// Rate limit check after burst exhaustion.
	entry2, _ := store.Authenticate(execID, token)
	rateLimited := false
	for i := 0; i < 10; i++ {
		if !entry2.AllowRequest(now) {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatal("expected rate limiter to throttle burst above MaxRequestsPerSec")
	}

	// Expiration check.
	mu.Lock()
	now = now.Add(10 * time.Minute)
	mu.Unlock()
	if _, err := store.Authenticate(execID, token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired lease err = %v, want ErrUnauthorized", err)
	}

	// Re-register and test Revoke.
	if _, err := store.Register(RegisterRequest{
		ExecutionID:    execID,
		Token:          token,
		AllowedHosts:   []string{"example.com"},
		IncludePaths:   []string{"/*"},
		AllowedMethods: []string{"GET"},
		TTLSeconds:     300,
	}); err != nil {
		t.Fatalf("re-Register: %v", err)
	}
	if !store.Revoke(execID) {
		t.Fatal("expected Revoke to return true")
	}
	if _, err := store.Authenticate(execID, token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked lease err = %v, want ErrUnauthorized", err)
	}
	if swept := store.SweepExpired(); swept == 0 {
		t.Fatal("expected SweepExpired to remove revoked lease")
	}
	if strings.Contains(hdr, "wrong") {
		t.Fatal("unreachable")
	}
}
