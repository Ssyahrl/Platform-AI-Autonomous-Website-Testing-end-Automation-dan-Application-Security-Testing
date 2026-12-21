package config

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"testing"
	"time"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestLoadFromEnvDefaults(t *testing.T) {
	cfg, err := LoadFromEnv(mapEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("expected valid default config, got error: %v", err)
	}
	if cfg.Addr() != "127.0.0.1:8090" {
		t.Fatalf("expected default addr 127.0.0.1:8090, got %s", cfg.Addr())
	}
	if cfg.ReadTimeout != 15*time.Second || cfg.WriteTimeout != 30*time.Second || cfg.IdleTimeout != 60*time.Second {
		t.Fatalf("unexpected default HTTP timeouts: %+v", cfg)
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Fatalf("expected 10s shutdown timeout, got %s", cfg.ShutdownTimeout)
	}
	if cfg.SlogLevel() != slog.LevelInfo {
		t.Fatalf("expected info slog level, got %v", cfg.SlogLevel())
	}
}

func TestLoadFromEnvCustomAndServerAddrFallback(t *testing.T) {
	cfg, err := LoadFromEnv(mapEnv(map[string]string{
		"SENTRIQ_SERVER_ADDR":          "127.0.0.1:8095",
		"SENTRIQ_HTTP_READ_TIMEOUT":    "5s",
		"SENTRIQ_HTTP_WRITE_TIMEOUT":   "12s",
		"SENTRIQ_HTTP_IDLE_TIMEOUT":    "45s",
		"SENTRIQ_HTTP_REQUEST_TIMEOUT": "20s",
		"SENTRIQ_SHUTDOWN_TIMEOUT":     "8s",
		"SENTRIQ_LOG_LEVEL":            "DEBUG",
	}))
	if err != nil {
		t.Fatalf("expected valid custom config, got error: %v", err)
	}
	if cfg.Addr() != "127.0.0.1:8095" {
		t.Fatalf("expected 127.0.0.1:8095, got %s", cfg.Addr())
	}
	if cfg.SlogLevel() != slog.LevelDebug {
		t.Fatalf("expected debug level, got %v", cfg.SlogLevel())
	}

	// Split host/port overrides SENTRIQ_SERVER_ADDR.
	cfg2, err := LoadFromEnv(mapEnv(map[string]string{
		"SENTRIQ_SERVER_ADDR": "127.0.0.1:8095",
		"SENTRIQ_HTTP_PORT":   "9090",
	}))
	if err != nil {
		t.Fatalf("expected override config valid, got: %v", err)
	}
	if cfg2.Addr() != "127.0.0.1:9090" {
		t.Fatalf("expected 127.0.0.1:9090, got %s", cfg2.Addr())
	}
}

func TestLoadFromEnvRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"bad port non-numeric", map[string]string{"SENTRIQ_HTTP_PORT": "abc"}},
		{"port zero", map[string]string{"SENTRIQ_HTTP_PORT": "0"}},
		{"port too high", map[string]string{"SENTRIQ_HTTP_PORT": "65536"}},
		{"empty host whitespace", map[string]string{"SENTRIQ_HTTP_HOST": "   "}},
		{"host invalid slash", map[string]string{"SENTRIQ_HTTP_HOST": "127.0.0.1/24"}},
		{"bad server addr", map[string]string{"SENTRIQ_SERVER_ADDR": "not-host-port"}},
		{"negative read timeout", map[string]string{"SENTRIQ_HTTP_READ_TIMEOUT": "-1s"}},
		{"zero write timeout", map[string]string{"SENTRIQ_HTTP_WRITE_TIMEOUT": "0s"}},
		{"invalid idle timeout", map[string]string{"SENTRIQ_HTTP_IDLE_TIMEOUT": "fast"}},
		{"zero shutdown timeout", map[string]string{"SENTRIQ_SHUTDOWN_TIMEOUT": "0s"}},
		{"invalid log level", map[string]string{"SENTRIQ_LOG_LEVEL": "trace"}},
		{"invalid env", map[string]string{"SENTRIQ_ENV": "staging-unknown"}},
		{"short jwt secret", map[string]string{"SENTRIQ_JWT_SECRET": "too-short-secret"}},
		{"invalid master key non-base64", map[string]string{"SENTRIQ_MASTER_KEY": "not-base64!!!"}},
		{"invalid master key wrong length", map[string]string{"SENTRIQ_MASTER_KEY": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 16))}},
		{"invalid master key all zero", map[string]string{"SENTRIQ_MASTER_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32))}},
		{"invalid lab subnet cidr", map[string]string{"SENTRIQ_LAB_SUBNET_CIDR": "not-a-cidr"}},
		{"overlapping lab and worker subnet", map[string]string{"SENTRIQ_LAB_SUBNET_CIDR": "172.28.0.0/24", "SENTRIQ_WORKER_SUBNET_CIDR": "172.28.0.0/24"}},
		{"production insecure cookie", map[string]string{"SENTRIQ_ENV": "production", "SENTRIQ_COOKIE_SECURE": "false"}},
		{"invalid origin with path", map[string]string{"SENTRIQ_ALLOWED_ORIGINS": "https://app.example.com/subpath"}},
		{"local AI forbidden postgres port", map[string]string{"SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS": "127.0.0.1:5433"}},
		{"local AI metadata endpoint", map[string]string{"SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS": "169.254.169.254:11434"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadFromEnv(mapEnv(tc.env)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestProductionDefaultsAndValidateAuth(t *testing.T) {
	cfg, err := LoadFromEnv(mapEnv(map[string]string{
		"SENTRIQ_ENV":             "production",
		"SENTRIQ_DB_DSN":          "postgres://sentriq@127.0.0.1:5433/sentriq",
		"SENTRIQ_JWT_SECRET":      "0123456789abcdef0123456789abcdef-test-value",
		"SENTRIQ_ALLOWED_ORIGINS": "https://sentriq.example.com",
	}))
	if err != nil {
		t.Fatalf("expected valid production config, got: %v", err)
	}
	if !cfg.CookieSecure {
		t.Fatal("expected CookieSecure=true by default in production")
	}
	if err := cfg.ValidateAuth(); err != nil {
		t.Fatalf("expected ValidateAuth to pass, got: %v", err)
	}

	cfgMissingAuth, err := LoadFromEnv(mapEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("LoadFromEnv empty: %v", err)
	}
	if err := cfgMissingAuth.ValidateAuth(); err == nil {
		t.Fatal("expected ValidateAuth to fail when DBDSN and JWTSecret are missing")
	}

	validMasterKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5A}, 32))
	cfgVaultOK, err := LoadFromEnv(mapEnv(map[string]string{
		"SENTRIQ_MASTER_KEY": validMasterKey,
	}))
	if err != nil {
		t.Fatalf("LoadFromEnv with valid master key: %v", err)
	}
	if err := cfgVaultOK.ValidateVault(); err != nil {
		t.Fatalf("expected ValidateVault to succeed, got: %v", err)
	}

	for _, bad := range []string{"", "REPLACE_WITH_BASE64_32_BYTE_KEY"} {
		cfgBad, err := LoadFromEnv(mapEnv(map[string]string{"SENTRIQ_MASTER_KEY": bad}))
		if err != nil {
			t.Fatalf("LoadFromEnv(%q): %v", bad, err)
		}
		if err := cfgBad.ValidateVault(); err == nil {
			t.Fatalf("expected ValidateVault to fail for %q", bad)
		}
	}
}
