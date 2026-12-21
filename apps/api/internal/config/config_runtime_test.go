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
