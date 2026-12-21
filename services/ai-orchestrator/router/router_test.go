package router_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type memStore struct{ cfgs []orch.Config }

func (m *memStore) ListEnabled(_ context.Context, userID string) ([]orch.Config, error) {
	var out []orch.Config
	for _, c := range m.cfgs {
		if c.OwnerUserID == userID && c.IsEnabled {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *memStore) Get(_ context.Context, userID, id string) (orch.Config, error) {
	for _, c := range m.cfgs {
		if c.ID == id && c.OwnerUserID == userID {
			return c, nil
		}
	}
	return orch.Config{}, errors.New("not found")
}

type fakeProv struct {
	err  error
	seen *[]orch.ChatMessage
}

func (f fakeProv) Check(context.Context) orch.CheckResult { return orch.CheckResult{} }
func (f fakeProv) Chat(_ context.Context, r orch.ChatRequest) (orch.ChatResponse, error) {
	if f.seen != nil {
		*f.seen = r.Messages
	}
	if f.err != nil {
		return orch.ChatResponse{}, f.err
	}
	return orch.ChatResponse{Content: "ok", TokensIn: 1, TokensOut: 1}, nil
}

func cfg(id, owner, ptype, kind string, def bool) orch.Config {
	return orch.Config{ID: id, OwnerUserID: owner, ProviderType: ptype, AdapterKind: kind, ModelID: "m", IsEnabled: true, IsDefault: def, MaxContextTokens: 1000}
}

var req = orch.ChatRequest{Messages: []orch.ChatMessage{{Role: "user", Content: "hello"}}}

func TestRouterIsolationAndLocalOwnerOnly(t *testing.T) {
	store := &memStore{cfgs: []orch.Config{
		cfg("owner-cloud", "owner", orch.ProviderCloud, orch.KindOpenAI, false),
		cfg("owner-local", "owner", orch.ProviderLocal, orch.KindOllama, true),
		cfg("qa-cloud", "qa", orch.ProviderCloud, orch.KindGemini, true),
	}}
	var used []string
	r, _ := router.New(store, func(c orch.Config) (orch.Provider, error) {
		used = append(used, c.ID)
		return fakeProv{}, nil
	}, nil)
	ctx := context.Background()
	owner := router.Caller{UserID: "owner", IsOwner: true}
	qa := router.Caller{UserID: "qa"}

	// Default selection is per-user.
	if _, u, err := r.Complete(ctx, qa, router.Selection{}, req); err != nil || u.ConfigID != "qa-cloud" {
		t.Fatalf("qa default: %v %+v", err, u)
	}
	if _, u, err := r.Complete(ctx, owner, router.Selection{}, req); err != nil || u.ConfigID != "owner-local" {
		t.Fatalf("owner default: %v %+v", err, u)
	}
	// QA cannot reference the Owner's configuration (cloud or local).
	for _, id := range []string{"owner-cloud", "owner-local"} {
		if _, _, err := r.Complete(ctx, qa, router.Selection{ConfigID: id}, req); !errors.Is(err, router.ErrConfigNotFound) {
			t.Fatalf("qa -> %s: want ErrConfigNotFound, got %v", id, err)
		}
	}
	// Local config owned by a non-owner is still rejected (defense in depth).
	store.cfgs = append(store.cfgs, cfg("qa-local", "qa", orch.ProviderLocal, orch.KindOllama, false))
	if _, _, err := r.Complete(ctx, qa, router.Selection{ConfigID: "qa-local"}, req); !errors.Is(err, router.ErrLocalAIForbidden) {
		t.Fatalf("want ErrLocalAIForbidden, got %v", err)
	}
	cands, _ := r.Candidates(ctx, qa, router.Selection{})
	for _, c := range cands {
		if c.ProviderType == orch.ProviderLocal || c.OwnerUserID != "qa" {
			t.Fatalf("candidate leak: %+v", c)
		}
	}
}

func TestRouterNoConfigNoCrossUserFallbackAndPrivacy(t *testing.T) {
	store := &memStore{cfgs: []orch.Config{cfg("owner-cloud", "owner", orch.ProviderCloud, orch.KindOpenAI, true)}}
	r, _ := router.New(store, func(orch.Config) (orch.Provider, error) { return fakeProv{}, nil }, nil)
	ctx := context.Background()

	// Invited user with no key: explicit configuration-required error; Owner's key is NOT used.
	if _, _, err := r.Complete(ctx, router.Caller{UserID: "qa"}, router.Selection{}, req); !errors.Is(err, router.ErrNoProvider) {
		t.Fatalf("want ErrNoProvider, got %v", err)
	}
	// Confidential scope blocks cloud even for the Owner.
	if _, _, err := r.Complete(ctx, router.Caller{UserID: "owner", IsOwner: true}, router.Selection{Confidential: true}, req); !errors.Is(err, router.ErrPrivacyBlocked) {
		t.Fatalf("want ErrPrivacyBlocked, got %v", err)
	}
}

func TestRouterFallbackWithinSameUserOnlyAndDegraded(t *testing.T) {
	store := &memStore{cfgs: []orch.Config{
		cfg("a", "u1", orch.ProviderCloud, orch.KindOpenAI, true),
		cfg("b", "u1", orch.ProviderCloud, orch.KindGemini, false),
		cfg("other", "u2", orch.ProviderCloud, orch.KindAnthropic, true),
	}}
	var order []string
	r, _ := router.New(store, func(c orch.Config) (orch.Provider, error) {
		order = append(order, c.ID)
		if c.ID == "a" {
			return fakeProv{err: &orch.ProviderError{Status: orch.StatusUnavailable, Message: "down"}}, nil
		}
		return fakeProv{}, nil
	}, nil)
	_, u, err := r.Complete(context.Background(), router.Caller{UserID: "u1"}, router.Selection{}, req)
	if err != nil || u.ConfigID != "b" || !u.Degraded || strings.Join(order, ",") != "a,b" {
		t.Fatalf("fallback: err=%v usage=%+v order=%v", err, u, order)
	}

	// Everything down -> degraded_unavailable, never another user's provider.
	order = nil
	r2, _ := router.New(store, func(c orch.Config) (orch.Provider, error) {
		order = append(order, c.ID)
		return fakeProv{err: &orch.ProviderError{Status: orch.StatusTimeout, Message: "t"}}, nil
	}, nil)
	if _, _, err := r2.Complete(context.Background(), router.Caller{UserID: "u1"}, router.Selection{}, req); !errors.Is(err, router.ErrDegradedUnavailab) {
		t.Fatalf("want degraded_unavailable, got %v", err)
	}
	for _, id := range order {
		if id == "other" {
			t.Fatal("cross-user fallback occurred")
		}
	}
	// Explicit config id never falls back.
	order = nil
	if _, _, err := r2.Complete(context.Background(), router.Caller{UserID: "u1"}, router.Selection{ConfigID: "a"}, req); err == nil || len(order) != 1 {
		t.Fatalf("explicit selection must not fall back: %v %v", err, order)
	}
}

func TestPrivacyGateRedactionContextAndPrivateKey(t *testing.T) {
	store := &memStore{cfgs: []orch.Config{cfg("c", "u1", orch.ProviderCloud, orch.KindOpenAI, true)}}
	var seen []orch.ChatMessage
	r, _ := router.New(store, func(orch.Config) (orch.Provider, error) { return fakeProv{seen: &seen}, nil }, nil)
	ctx := context.Background()
	caller := router.Caller{UserID: "u1"}

	secret := "sk-abcdefghijklmnopqrstuvwxyz123456"
	if _, _, err := r.Complete(ctx, caller, router.Selection{}, orch.ChatRequest{Messages: []orch.ChatMessage{{Role: "user", Content: "key is " + secret + " and password=hunter2"}}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(seen[0].Content, secret) || strings.Contains(seen[0].Content, "hunter2") {
		t.Fatalf("secret reached provider: %q", seen[0].Content)
	}
	pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
	if _, _, err := r.Complete(ctx, caller, router.Selection{}, orch.ChatRequest{Messages: []orch.ChatMessage{{Role: "user", Content: pemHeader}}}); !errors.Is(err, router.ErrPrivacyBlocked) {
		t.Fatalf("private key must block cloud: %v", err)
	}
	if _, _, err := r.Complete(ctx, caller, router.Selection{}, orch.ChatRequest{Messages: []orch.ChatMessage{{Role: "user", Content: strings.Repeat("x", 5000)}}}); !errors.Is(err, router.ErrContextExceeded) {
		t.Fatalf("want ErrContextExceeded, got %v", err)
	}
}
