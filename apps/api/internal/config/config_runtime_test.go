package config_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/config"
)

func writeTestCertDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sentriq-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "sentriq-test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caTmpl, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), cliPEM, 0o600); err != nil {
		t.Fatalf("write cert.pem: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatalf("write key.pem: %v", err)
	}
	return dir
}

func TestRuntimeConfigValidation(t *testing.T) {
	certDir := writeTestCertDir(t)

	baseEnv := func(overrides map[string]string) func(string) string {
		vals := map[string]string{
			"SENTRIQ_ENV": "development",
		}
		for k, v := range overrides {
			vals[k] = v
		}
		return func(k string) string { return vals[k] }
	}

	cfg, err := config.LoadFromEnv(baseEnv(nil))
	if err != nil {
		t.Fatalf("default LoadFromEnv: %v", err)
	}
	if cfg.DockerInternalNetwork != "sentriq-worker-internal" || cfg.WorkerMaxMemoryMB != 3584 || cfg.WorkerMaxPidsLimit != 512 {
		t.Fatalf("unexpected default runtime config: %+v", cfg)
	}
	if !cfg.ExecutionManagerEnabled {
		t.Fatal("expected ExecutionManagerEnabled to default to true in development")
	}
	if cfgTest, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_ENV": "test"})); err != nil || cfgTest.ExecutionManagerEnabled {
		t.Fatalf("expected ExecutionManagerEnabled default false in test, got (%v, %v)", cfgTest.ExecutionManagerEnabled, err)
	}
	if cfgProd, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_ENV": "production"})); err != nil || cfgProd.ExecutionManagerEnabled {
		t.Fatalf("expected ExecutionManagerEnabled default false in production, got (%v, %v)", cfgProd.ExecutionManagerEnabled, err)
	}
	if cfgOff, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_EXECUTION_MANAGER_ENABLED": "false"})); err != nil || cfgOff.ExecutionManagerEnabled {
		t.Fatalf("expected explicit SENTRIQ_EXECUTION_MANAGER_ENABLED=false honored, got (%v, %v)", cfgOff.ExecutionManagerEnabled, err)
	}

	for _, badNet := range []string{"host", "bridge", "default", "none"} {
		if _, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_DOCKER_INTERNAL_NET": badNet})); err == nil {
			t.Fatalf("expected SENTRIQ_DOCKER_INTERNAL_NET=%q to fail", badNet)
		}
	}

	// Unauthenticated TCP via SENTRIQ_DOCKER_HOST or DOCKER_HOST fallback is rejected.
	if _, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_DOCKER_HOST": "tcp://127.0.0.1:2375"})); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected unauthenticated tcp:// SENTRIQ_DOCKER_HOST rejected, got %v", err)
	}
	if _, err := config.LoadFromEnv(baseEnv(map[string]string{"DOCKER_HOST": "tcp://127.0.0.1:2375"})); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected unauthenticated tcp:// DOCKER_HOST bypass rejected, got %v", err)
	}

	// Disallowed schemes rejected.
	for _, badHost := range []string{"http://127.0.0.1:2375", "https://127.0.0.1:2376", "ssh://root@docker.internal"} {
		if _, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_DOCKER_HOST": badHost})); err == nil {
			t.Fatalf("expected disallowed DockerHost %q to fail", badHost)
		}
	}

	// TLS boolean without cert path is rejected fail-closed.
	if _, err := config.LoadFromEnv(baseEnv(map[string]string{
		"SENTRIQ_DOCKER_HOST":       "tcp://127.0.0.1:2376",
		"SENTRIQ_DOCKER_TLS_VERIFY": "true",
	})); err == nil {
		t.Fatal("expected tcp:// with TLSVerify=true but missing cert path to fail")
	}

	// TLS verification + valid mTLS cert path accepted.
	if _, err := config.LoadFromEnv(baseEnv(map[string]string{
		"SENTRIQ_DOCKER_HOST":       "tcp://127.0.0.1:2376",
		"SENTRIQ_DOCKER_TLS_VERIFY": "true",
		"SENTRIQ_DOCKER_CERT_PATH":  certDir,
	})); err != nil {
		t.Fatalf("expected TLS-verified tcp:// DOCKER_HOST with certs accepted, got %v", err)
	}

	// Production fail-closed checks: reject unvalidated DOCKER_HOST fallback and conflicting hosts.
	if _, err := config.LoadFromEnv(baseEnv(map[string]string{
		"SENTRIQ_ENV": "production",
		"DOCKER_HOST": "unix:///var/run/docker.sock",
	})); err == nil {
		t.Fatal("expected DOCKER_HOST env fallback without SENTRIQ_DOCKER_HOST rejected in production")
	}
	if _, err := config.LoadFromEnv(baseEnv(map[string]string{
		"SENTRIQ_ENV":               "production",
		"SENTRIQ_DOCKER_HOST":       "tcp://127.0.0.1:2376",
		"SENTRIQ_DOCKER_TLS_VERIFY": "true",
		"SENTRIQ_DOCKER_CERT_PATH":  certDir,
	})); err != nil {
		t.Fatalf("expected valid production mTLS config accepted, got %v", err)
	}

	if _, err := config.LoadFromEnv(baseEnv(map[string]string{"SENTRIQ_WORKER_MAX_MEMORY_MB": "16384"})); err == nil {
		t.Fatal("expected excessive SENTRIQ_WORKER_MAX_MEMORY_MB rejected")
	}
}

func parseImagesLockRefs(t *testing.T, lockPath string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read images.lock: %v", err)
	}
	type lockEntry struct {
		repo   string
		tag    string
		digest string
	}
	entries := map[string]*lockEntry{}
	cur := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[images.") && strings.HasSuffix(line, "]") {
			cur = strings.TrimSuffix(strings.TrimPrefix(line, "[images."), "]")
			entries[cur] = &lockEntry{}
			continue
		}
		if cur == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		switch k {
		case "repository":
			entries[cur].repo = v
		case "tag":
			entries[cur].tag = v
		case "digest":
			entries[cur].digest = v
		}
	}
	out := make(map[string]string, len(entries))
	for name, e := range entries {
		if e.repo == "" || e.tag == "" || e.digest == "" {
			t.Fatalf("incomplete lock entry %s: %+v", name, e)
		}
		out[name] = e.repo + ":" + e.tag + "@" + e.digest
	}
	return out
}

func TestDefaultPinnedImagesMatchImagesLockAndFailClosed(t *testing.T) {
	lockRefs := parseImagesLockRefs(t, filepath.Join("..", "..", "..", "..", "deploy", "images.lock"))
	cfg, err := config.LoadFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatalf("default LoadFromEnv failed: %v", err)
	}

	checks := []struct {
		lockKey string
		envKey  string
		got     string
	}{
		{"egress_proxy", "SENTRIQ_EGRESS_PROXY_IMAGE", cfg.EgressProxyImage},
		{"automation_playwright", "SENTRIQ_WORKER_PLAYWRIGHT_IMAGE", cfg.WorkerPlaywrightImage},
		{"security_zap", "SENTRIQ_WORKER_ZAP_IMAGE", cfg.WorkerZAPImage},
		{"security_zap_active", "SENTRIQ_WORKER_ZAP_ACTIVE_IMAGE", cfg.WorkerZAPActiveImage},
		{"security_nuclei", "SENTRIQ_WORKER_NUCLEI_IMAGE", cfg.WorkerNucleiImage},
		{"source_audit", "SENTRIQ_WORKER_SOURCE_AUDIT_IMAGE", cfg.WorkerSourceAuditImage},
		{"pdf_renderer", "SENTRIQ_WORKER_PDF_RENDERER_IMAGE", cfg.WorkerPDFRendererImage},
	}

	for _, c := range checks {
		want, ok := lockRefs[c.lockKey]
		if !ok {
			t.Fatalf("missing [images.%s] in deploy/images.lock", c.lockKey)
		}
		if c.got != want {
			t.Fatalf("config default for %s mismatch:\n got: %s\nwant: %s", c.lockKey, c.got, want)
		}
		// Unpinned or mutable tags must fail closed.
		unpinned := strings.SplitN(want, "@", 2)[0]
		if _, err := config.LoadFromEnv(func(k string) string {
			if k == c.envKey {
				return unpinned
			}
			return ""
		}); err == nil {
			t.Fatalf("expected unpinned %s=%q to fail closed", c.envKey, unpinned)
		}
		if _, err := config.LoadFromEnv(func(k string) string {
			if k == c.envKey {
				return "sentriq/evil:latest"
			}
			return ""
		}); err == nil {
			t.Fatalf("expected mutable :latest tag for %s to fail closed", c.envKey)
		}
	}
}
