package aimodel

import (
	"context"
	"strings"
	"testing"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

func TestMaskAPIKeyAndDefaultBaseURL(t *testing.T) {
	if got := MaskAPIKey(""); got != "" {
		t.Fatalf("expected empty mask, got %q", got)
	}
	if got := MaskAPIKey("short"); got != "********" {
		t.Fatalf("expected fixed mask for short secret, got %q", got)
	}
	sample := "test-input-identifier-9a1f"
	masked := MaskAPIKey(sample)
	if masked != "****9a1f" || strings.Contains(masked, "identifier") {
		t.Fatalf("expected ****9a1f without prefix leakage, got %q", masked)
	}

	if u := DefaultBaseURL(orch.KindNvidiaBuild, ""); u != "https://integrate.api.nvidia.com/v1" {
		t.Fatalf("unexpected NVIDIA Build default URL: %s", u)
	}
	if u := DefaultBaseURL(orch.KindOllama, "http://127.0.0.1:11434"); u != "http://127.0.0.1:11434" {
		t.Fatalf("unexpected Ollama default URL: %s", u)
	}
	if u := DefaultBaseURL(orch.KindOpenAICompat, ""); u != "" {
		t.Fatalf("expected empty default URL for generic openai_compat, got %s", u)
	}
}

func TestValidationHelpers(t *testing.T) {
	if kind, ptype, err := validateAdapterAndType("NVIDIA_BUILD", ""); err != nil || kind != orch.KindNvidiaBuild || ptype != orch.ProviderCloud {
		t.Fatalf("expected nvidia_build -> cloud, got kind=%s type=%s err=%v", kind, ptype, err)
	}
	if kind, ptype, err := validateAdapterAndType("ollama", "local"); err != nil || kind != orch.KindOllama || ptype != orch.ProviderLocal {
		t.Fatalf("expected ollama -> local, got kind=%s type=%s err=%v", kind, ptype, err)
	}
	if _, _, err := validateAdapterAndType("ollama", "cloud"); err == nil {
		t.Fatal("expected mismatch rejection when ollama is paired with provider_type=cloud")
	}
	if _, _, err := validateAdapterAndType("openai", "local"); err == nil {
		t.Fatal("expected mismatch rejection when openai is paired with provider_type=local")
	}
	if _, _, err := validateAdapterAndType("unknown_provider", ""); err == nil {
		t.Fatal("expected unknown adapter_kind rejection")
	}

	badCtx := 128
	if _, err := validateContextTokens(&badCtx); err == nil {
		t.Fatal("expected context token lower bound rejection")
	}
	badTemp := 2.5
	if _, err := validateTemperature(&badTemp); err == nil {
		t.Fatal("expected temperature > 2.0 rejection")
	}
	if _, err := validateRoutingTasks([]string{"test_planning", "unknown_task"}); err == nil {
		t.Fatal("expected unknown routing task rejection")
	}
	tasks, err := validateRoutingTasks([]string{"test_planning", "TEST_PLANNING", "source_audit"})
	if err != nil || len(tasks) != 2 {
		t.Fatalf("expected deduplicated routing tasks, got %v err=%v", tasks, err)
	}
}

func TestComputeProbeTimeout(t *testing.T) {
	base := 20 * time.Second
	reserve := 5 * time.Second

	if got := computeProbeTimeout(context.Background(), base, reserve); got != base {
		t.Fatalf("expected base %s without deadline, got %s", base, got)
	}

	genCtx, genCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer genCancel()
	if got := computeProbeTimeout(genCtx, base, reserve); got != base {
		t.Fatalf("expected base %s under 30s deadline, got %s", base, got)
	}

	tightCtx, tightCancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer tightCancel()
	gotTight := computeProbeTimeout(tightCtx, base, reserve)
	if gotTight <= 6*time.Second || gotTight > 7*time.Second {
		t.Fatalf("expected probe timeout clamped near 7s (12s - 5s reserve), got %s", gotTight)
	}

	tinyCtx, tinyCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer tinyCancel()
	if gotTiny := computeProbeTimeout(tinyCtx, base, reserve); gotTiny != base {
		t.Fatalf("expected base %s when remaining <= reserve, got %s", base, gotTiny)
	}
}
