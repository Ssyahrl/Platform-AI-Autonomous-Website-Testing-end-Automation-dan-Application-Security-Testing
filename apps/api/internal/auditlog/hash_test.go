package auditlog

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCanonicalizeMetadataDeterministic(t *testing.T) {
	m1 := map[string]any{
		"z_key": "value<>&",
		"a_key": 42,
		"nested": map[string]any{
			"beta":  true,
			"alpha": []any{"x", 1, nil},
		},
	}
	m2 := map[string]any{
		"nested": map[string]any{
			"alpha": []any{"x", 1.0, nil},
			"beta":  true,
		},
		"a_key": 42.0,
		"z_key": "value<>&",
	}

	b1, err := CanonicalizeMetadata(m1)
	if err != nil {
		t.Fatalf("CanonicalizeMetadata(m1): %v", err)
	}
	b2, err := CanonicalizeMetadata(m2)
	if err != nil {
		t.Fatalf("CanonicalizeMetadata(m2): %v", err)
	}

	const want = `{"a_key":42,"nested":{"alpha":["x",1,null],"beta":true},"z_key":"value<>&"}`
	if string(b1) != want {
		t.Fatalf("canonical JSON mismatch:\n got: %s\nwant: %s", string(b1), want)
	}
	if string(b1) != string(b2) {
		t.Fatalf("canonical JSON not deterministic:\n m1: %s\n m2: %s", string(b1), string(b2))
	}

	emptyBytes, err := CanonicalizeMetadata(nil)
	if err != nil {
		t.Fatalf("CanonicalizeMetadata(nil): %v", err)
	}
	if string(emptyBytes) != "{}" {
		t.Fatalf("expected {}, got %s", string(emptyBytes))
	}
}

func TestComputeEntryHashFormatAndUTCNormalization(t *testing.T) {
	actorID := "11111111-1111-4111-8111-111111111111"
	actorIP := "127.0.0.1"
	utcTime := time.Date(2026, 12, 9, 7, 45, 10, 123456789, time.UTC)
	jakartaZone := time.FixedZone("WIB", 7*3600)
	sameInstantWIB := utcTime.In(jakartaZone)

	h1, err := ComputeEntryHash(
		nil,
		&actorID,
		&actorIP,
		"user.seeded",
		"users",
		actorID,
		nil,
		map[string]any{"b": 2, "a": 1},
		utcTime,
	)
	if err != nil {
		t.Fatalf("ComputeEntryHash(utc): %v", err)
	}

	if len(h1) != 64 || !IsValidSHA256Hex(h1) {
		t.Fatalf("expected 64-char lowercase hex SHA-256, got %q", h1)
	}

	// Same instant in UTC+7 with different map insertion order and sub-microsecond
	// nanoseconds difference must yield the exact same hash.
	sameMicroDiffNano := sameInstantWIB.Truncate(time.Microsecond).Add(999 * time.Nanosecond)
	h2, err := ComputeEntryHash(
		nil,
		&actorID,
		&actorIP,
		"user.seeded",
		"users",
		actorID,
		nil,
		map[string]any{"a": 1, "b": 2},
		sameMicroDiffNano,
	)
	if err != nil {
		t.Fatalf("ComputeEntryHash(wib): %v", err)
	}
	if h1 != h2 {
		t.Fatalf("expected identical hash across timezone/nanosecond/key-order variations: %s != %s", h1, h2)
	}
}

func TestVerifyEntriesDetectsTamperingAndForks(t *testing.T) {
	ts1 := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	ts2 := ts1.Add(time.Second)

	h1, err := ComputeEntryHash(nil, nil, nil, "sys.init", "system", "boot", nil, map[string]any{"ok": true}, ts1)
	if err != nil {
		t.Fatalf("compute h1: %v", err)
	}
	h2, err := ComputeEntryHash(&h1, nil, nil, "sys.ready", "system", "boot", nil, map[string]any{"step": 2}, ts2)
	if err != nil {
		t.Fatalf("compute h2: %v", err)
	}

	validChain := []Entry{
		{
			ID:         1,
			EventType:  "sys.init",
			EntityType: "system",
			EntityID:   "boot",
			Metadata:   map[string]any{"ok": true},
			PrevHash:   nil,
			EntryHash:  h1,
			CreatedAt:  ts1,
		},
		{
			ID:         2,
			EventType:  "sys.ready",
			EntityType: "system",
			EntityID:   "boot",
			Metadata:   map[string]any{"step": float64(2)},
			PrevHash:   &h1,
			EntryHash:  h2,
			CreatedAt:  ts2,
		},
	}

	if err := VerifyEntries(validChain); err != nil {
		t.Fatalf("expected validChain to pass, got %v", err)
	}

	t.Run("tampered metadata fails", func(t *testing.T) {
		corrupt := []Entry{validChain[0], validChain[1]}
		corrupt[1].Metadata = map[string]any{"step": float64(999)}
		if err := VerifyEntries(corrupt); !errors.Is(err, ErrChainIntegrity) {
			t.Fatalf("expected ErrChainIntegrity for tampered metadata, got %v", err)
		}
	})

	t.Run("forked prev_hash fails", func(t *testing.T) {
		wrongPrev := strings.Repeat("a", 64)
		corrupt := []Entry{validChain[0], validChain[1]}
		corrupt[1].PrevHash = &wrongPrev
		if err := VerifyEntries(corrupt); !errors.Is(err, ErrChainIntegrity) {
			t.Fatalf("expected ErrChainIntegrity for broken prev_hash, got %v", err)
		}
	})

	t.Run("non-nil genesis prev_hash fails", func(t *testing.T) {
		nonNil := strings.Repeat("b", 64)
		corrupt := []Entry{validChain[0]}
		corrupt[0].PrevHash = &nonNil
		if err := VerifyEntries(corrupt); !errors.Is(err, ErrChainIntegrity) {
			t.Fatalf("expected ErrChainIntegrity for non-nil genesis prev_hash, got %v", err)
		}
	})

	t.Run("non-monotonic id fails", func(t *testing.T) {
		corrupt := []Entry{validChain[0], validChain[1]}
		corrupt[0].ID = 5
		corrupt[1].ID = 5
		if err := VerifyEntries(corrupt); !errors.Is(err, ErrChainIntegrity) {
			t.Fatalf("expected ErrChainIntegrity for non-monotonic id, got %v", err)
		}
	})
}

func TestInputAndFilterValidation(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("expected ErrNilDB, got %v", err)
	}

	badUUID := "not-a-uuid"
	if _, err := normalizeEntryInput(EntryInput{
		ActorID:    &badUUID,
		EventType:  "auth.login",
		EntityType: "users",
		EntityID:   "u1",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid actor_id, got %v", err)
	}

	badIP := "999.999.999.999"
	if _, err := normalizeEntryInput(EntryInput{
		ActorIP:    &badIP,
		EventType:  "auth.login",
		EntityType: "users",
		EntityID:   "u1",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid actor_ip, got %v", err)
	}

	ipWithPort := "127.0.0.1:54321"
	norm, err := normalizeEntryInput(EntryInput{
		ActorIP:    &ipWithPort,
		EventType:  "auth.login",
		EntityType: "users",
		EntityID:   "u1",
	})
	if err != nil {
		t.Fatalf("expected host:port actor_ip to normalize, got %v", err)
	}
	if norm.actorIP == nil || *norm.actorIP != "127.0.0.1" {
		t.Fatalf("expected normalized actor_ip 127.0.0.1, got %v", norm.actorIP)
	}

	now := time.Now().UTC()
	earlier := now.Add(-time.Hour)
	if _, err := normalizeFilter(Filter{From: &now, To: &earlier}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when From > To, got %v", err)
	}
	if _, err := normalizeFilter(Filter{Limit: MaxLimit + 1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when Limit > MaxLimit, got %v", err)
	}
}
