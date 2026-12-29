package secassessment

import (
	"context"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

type localityStubCompleter struct {
	isLocal bool
	known   bool
	calls   atomic.Int32
	fn      func(ctx context.Context, sel router.Selection, req orch.ChatRequest, call int32) (orch.ChatResponse, router.Usage, error)
}

func (l *localityStubCompleter) IsLocalSelection(_ context.Context, _ router.Caller, _ router.Selection) (bool, bool) {
	return l.isLocal, l.known
}

func (l *localityStubCompleter) Complete(ctx context.Context, _ router.Caller, sel router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	n := l.calls.Add(1)
	return l.fn(ctx, sel, req, n)
}

func validAcceptJSON() string {
	return `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.9,"rationale":"Matches reflected XSS evidence."}`
}

func mustEnrichedXSS(t *testing.T) EnrichedFinding {
	t.Helper()
	reg, err := vulnintel.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("NewDefaultRegistry: %v", err)
	}
	ef, err := EnrichFindingWithRegistry(reg, sampleXSSFinding("00000000-0000-0000-0000-000000000001", []string{"ev-1"}))
	if err != nil {
		t.Fatalf("EnrichFindingWithRegistry: %v", err)
	}
	return ef
}

func TestAIVerifyTimeout_ResolutionAndClamping(t *testing.T) {
	reg, _ := vulnintel.NewDefaultRegistry()
	caller := router.Caller{UserID: "u1", IsOwner: true}

	// Default cloud vs default local isolation.
	vDefault := &AIIdentifierVerifier{Registry: reg, Completer: &localityStubCompleter{isLocal: false, known: true}}
	if d, local := vDefault.ResolveTimeout(context.Background(), VerifyIdentifierRequest{Caller: caller}); d != DefaultAIVerifyTimeout || local {
		t.Fatalf("expected cloud default %s (local=false), got %s (local=%v)", DefaultAIVerifyTimeout, d, local)
	}
	vLocalDefault := &AIIdentifierVerifier{Registry: reg, Completer: &localityStubCompleter{isLocal: true, known: true}}
	if d, local := vLocalDefault.ResolveTimeout(context.Background(), VerifyIdentifierRequest{Caller: caller}); d != DefaultAIVerifyLocalTimeout || !local {
		t.Fatalf("expected local default %s (local=true), got %s (local=%v)", DefaultAIVerifyLocalTimeout, d, local)
	}

	// Explicit cloud Timeout stays short while LocalTimeout serves local cold-load.
	vSplit := &AIIdentifierVerifier{
		Registry:     reg,
		Completer:    &localityStubCompleter{isLocal: false, known: true},
		Timeout:      12 * time.Second,
		LocalTimeout: 50 * time.Second,
	}
	if d, local := vSplit.ResolveTimeout(context.Background(), VerifyIdentifierRequest{Caller: caller, Confidential: false}); d != 12*time.Second || local {
		t.Fatalf("cloud must use Timeout=12s, got %s (local=%v)", d, local)
	}
	if d, local := vSplit.ResolveTimeout(context.Background(), VerifyIdentifierRequest{Caller: caller, Confidential: true}); d != 50*time.Second || !local {
		t.Fatalf("confidential/local must use LocalTimeout=50s, got %s (local=%v)", d, local)
	}

	// Bounds clamping prevents zero/sub-100ms or infinite deadlines.
	if got := clampVerifyTimeout(5*time.Millisecond, DefaultAIVerifyTimeout); got != MinAIVerifyTimeout {
		t.Fatalf("expected clamp to MinAIVerifyTimeout=%s, got %s", MinAIVerifyTimeout, got)
	}
	if got := clampVerifyTimeout(10*time.Minute, DefaultAIVerifyTimeout); got != MaxAIVerifyTimeout {
		t.Fatalf("expected clamp to MaxAIVerifyTimeout=%s, got %s", MaxAIVerifyTimeout, got)
	}
}

func TestAIVerifyTimeout_ColdWarmSwitchCancelAndNoLeak(t *testing.T) {
	reg, _ := vulnintel.NewDefaultRegistry()
	ef := mustEnrichedXSS(t)
	caller := router.Caller{UserID: "u1", IsOwner: true}

	// 1. Cold-load succeeds within LocalTimeout (cloud Timeout stays shorter).
	compCold := &localityStubCompleter{
		isLocal: true,
		known:   true,
		fn: func(ctx context.Context, _ router.Selection, req orch.ChatRequest, _ int32) (orch.ChatResponse, router.Usage, error) {
			if !req.JSONMode {
				t.Errorf("JSONMode must remain enabled")
			}
			select {
			case <-time.After(180 * time.Millisecond):
				return orch.ChatResponse{Content: validAcceptJSON()}, router.Usage{AdapterKind: "ollama", ModelID: "cold-model"}, nil
			case <-ctx.Done():
				return orch.ChatResponse{}, router.Usage{}, ctx.Err()
			}
		},
	}
	v := &AIIdentifierVerifier{
		Registry:     reg,
		Completer:    compCold,
		Timeout:      100 * time.Millisecond, // too short if cloud timeout were wrongly applied
		LocalTimeout: 500 * time.Millisecond,
		MaxRetries:   0,
	}
	gotCold, resCold, err := v.Verify(context.Background(), VerifyIdentifierRequest{
		Caller: caller, ProjectID: ef.RawFinding.ProjectID, Finding: ef, EvidencePresent: true,
	})
	if err != nil || resCold.DeterministicOnly || gotCold.Lifecycle.AIVerification != StageAIVerified {
		t.Fatalf("expected local cold-load VERIFIED within LocalTimeout, got err=%v stage=%s res=%+v", err, gotCold.Lifecycle.AIVerification, resCold)
	}
	if gotCold.Lifecycle.Confirmation != StageConfirmPotential {
		t.Fatalf("AI verification MUST NOT confirm finding")
	}

	// 2. Unresponsive provider times out cleanly, classifies StatusTimeout, and leaks zero goroutines.
	beforeG := runtime.NumGoroutine()
	compHang := &localityStubCompleter{
		isLocal: true,
		known:   true,
		fn: func(ctx context.Context, _ router.Selection, _ orch.ChatRequest, _ int32) (orch.ChatResponse, router.Usage, error) {
			<-ctx.Done()
			return orch.ChatResponse{}, router.Usage{}, &orch.ProviderError{Status: orch.StatusTimeout, Message: "connection timed out"}
		},
	}
	vHang := &AIIdentifierVerifier{Registry: reg, Completer: compHang, LocalTimeout: 120 * time.Millisecond, MaxRetries: 1}
	t0 := time.Now()
	gotHang, resHang, err := vHang.Verify(context.Background(), VerifyIdentifierRequest{
		Caller: caller, ProjectID: ef.RawFinding.ProjectID, Finding: ef, EvidencePresent: true,
	})
	elapsed := time.Since(t0)
	if err != nil || !resHang.DeterministicOnly || gotHang.Lifecycle.AIVerification != StageAIDegradedFallback {
		t.Fatalf("expected fail-closed DEGRADED_FALLBACK on timeout, got err=%v stage=%s res=%+v", err, gotHang.Lifecycle.AIVerification, resHang)
	}
	if !strings.Contains(strings.ToLower(resHang.FallbackReason), "timed out") {
		t.Fatalf("expected 'timed out' fallback reason for ProviderError StatusTimeout, got %q", resHang.FallbackReason)
	}
	if elapsed > time.Second {
		t.Fatalf("timeout handler took too long: %s", elapsed)
	}
	time.Sleep(30 * time.Millisecond)
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+1 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", beforeG, afterG)
	}

	// 3. Parent context cancellation stops immediately with zero wasted retries.
	compCancel := &localityStubCompleter{
		isLocal: true,
		known:   true,
		fn: func(ctx context.Context, _ router.Selection, _ orch.ChatRequest, _ int32) (orch.ChatResponse, router.Usage, error) {
			<-ctx.Done()
			return orch.ChatResponse{}, router.Usage{}, ctx.Err()
		},
	}
	vCancel := &AIIdentifierVerifier{Registry: reg, Completer: compCancel, LocalTimeout: 2 * time.Second, MaxRetries: 2}
	parentCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	gotC, resC, err := vCancel.Verify(parentCtx, VerifyIdentifierRequest{
		Caller: caller, ProjectID: ef.RawFinding.ProjectID, Finding: ef, EvidencePresent: true,
	})
	if err != nil || !resC.DeterministicOnly || gotC.Lifecycle.AIVerification != StageAIDegradedFallback {
		t.Fatalf("expected fail-closed fallback on cancel, got err=%v stage=%s res=%+v", err, gotC.Lifecycle.AIVerification, resC)
	}
	if compCancel.calls.Load() != 1 {
		t.Fatalf("parent cancellation MUST NOT retry; calls=%d", compCancel.calls.Load())
	}
	if !strings.Contains(strings.ToLower(resC.FallbackReason), "canceled") {
		t.Fatalf("expected 'canceled' fallback reason, got %q", resC.FallbackReason)
	}

	// 4. Model switching (model A -> model B) succeeds cleanly with distinct selections.
	seenModels := make([]string, 0, 2)
	compSwitch := &localityStubCompleter{
		isLocal: true,
		known:   true,
		fn: func(_ context.Context, sel router.Selection, _ orch.ChatRequest, _ int32) (orch.ChatResponse, router.Usage, error) {
			seenModels = append(seenModels, sel.ConfigID)
			return orch.ChatResponse{Content: validAcceptJSON()}, router.Usage{AdapterKind: "ollama", ModelID: sel.ConfigID}, nil
		},
	}
	vSwitch := &AIIdentifierVerifier{Registry: reg, Completer: compSwitch, LocalTimeout: 500 * time.Millisecond}
	for _, cfgID := range []string{"model-a", "model-b"} {
		_, r, e := vSwitch.Verify(context.Background(), VerifyIdentifierRequest{
			Caller: caller, ProjectID: ef.RawFinding.ProjectID, ModelConfigID: cfgID, Finding: ef, EvidencePresent: true,
		})
		if e != nil || r.DeterministicOnly {
			t.Fatalf("model switch %s failed: err=%v res=%+v", cfgID, e, r)
		}
	}
	if len(seenModels) != 2 || seenModels[0] != "model-a" || seenModels[1] != "model-b" {
		t.Fatalf("unexpected switched model sequence: %v", seenModels)
	}
}
