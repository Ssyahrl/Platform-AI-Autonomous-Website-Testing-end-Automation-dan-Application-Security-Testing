package config_test

import (
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/config"
)

func TestConfig_AIVerifyTimeoutValidation(t *testing.T) {
	baseEnv := func(overrides map[string]string) func(string) string {
		m := map[string]string{"SENTRIQ_ENV": "development"}
		for k, v := range overrides {
			m[k] = v
		}
		return func(k string) string { return m[k] }
	}

	// Valid defaults keep cloud fast (15s) and local tolerant (45s).
	cfg, err := config.LoadFromEnv(baseEnv(nil))
	if err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if cfg.AIVerifyTimeout != 15*time.Second || cfg.AIVerifyLocalTimeout != 45*time.Second || cfg.AIVerifyMaxRetries != 1 {
		t.Fatalf("unexpected defaults: timeout=%s local=%s retries=%d", cfg.AIVerifyTimeout, cfg.AIVerifyLocalTimeout, cfg.AIVerifyMaxRetries)
	}

	// Valid overrides.
	cfg2, err := config.LoadFromEnv(baseEnv(map[string]string{
		"SENTRIQ_AI_VERIFY_TIMEOUT":       "12s",
		"SENTRIQ_AI_VERIFY_LOCAL_TIMEOUT": "60s",
		"SENTRIQ_AI_VERIFY_MAX_RETRIES":   "0",
	}))
	if err != nil || cfg2.AIVerifyTimeout != 12*time.Second || cfg2.AIVerifyLocalTimeout != 60*time.Second || cfg2.AIVerifyMaxRetries != 0 {
		t.Fatalf("valid overrides failed: err=%v cfg=%+v", err, cfg2)
	}

	// Invalid overrides rejected.
	for _, bad := range []map[string]string{
		{"SENTRIQ_AI_VERIFY_TIMEOUT": "not-a-duration"},
		{"SENTRIQ_AI_VERIFY_TIMEOUT": "500ms"},
		{"SENTRIQ_AI_VERIFY_LOCAL_TIMEOUT": "300s"},
		{"SENTRIQ_AI_VERIFY_LOCAL_TIMEOUT": "-5s"},
		{"SENTRIQ_AI_VERIFY_MAX_RETRIES": "5"},
		{"SENTRIQ_AI_VERIFY_MAX_RETRIES": "abc"},
	} {
		if _, err := config.LoadFromEnv(baseEnv(bad)); err == nil {
			t.Fatalf("expected invalid env %v to fail validation", bad)
		}
	}
}
