package runtime

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type fakeDockerAPI struct {
	networks         map[string]network.Inspect
	images           map[string]image.InspectResponse
	createResp       container.CreateResponse
	postInspect      *container.InspectResponse
	removedIDs       []string
	createdImageSeen string
	inspectNetCalled bool
}

func (f *fakeDockerAPI) Ping(context.Context) (types.Ping, error) {
	return types.Ping{}, nil
}

func (f *fakeDockerAPI) NetworkList(context.Context, network.ListOptions) ([]network.Summary, error) {
	return nil, nil
}

func (f *fakeDockerAPI) NetworkCreate(context.Context, string, network.CreateOptions) (network.CreateResponse, error) {
	return network.CreateResponse{}, nil
}

func (f *fakeDockerAPI) NetworkRemove(context.Context, string) error {
	return nil
}

func (f *fakeDockerAPI) NetworkConnect(context.Context, string, string, *network.EndpointSettings) error {
	return nil
}

func (f *fakeDockerAPI) ContainerList(context.Context, container.ListOptions) ([]container.Summary, error) {
	return nil, nil
}

func (f *fakeDockerAPI) NetworkInspect(_ context.Context, networkID string, _ network.InspectOptions) (network.Inspect, error) {
	f.inspectNetCalled = true
	n, ok := f.networks[networkID]
	if !ok {
		return network.Inspect{}, errdefs.ErrNotFound
	}
	return n, nil
}

func (f *fakeDockerAPI) ImageInspect(_ context.Context, imageID string, _ ...client.ImageInspectOption) (image.InspectResponse, error) {
	img, ok := f.images[imageID]
	if !ok {
		return image.InspectResponse{}, errdefs.ErrNotFound
	}
	return img, nil
}

func (f *fakeDockerAPI) ContainerCreate(_ context.Context, cfg *container.Config, _ *container.HostConfig, _ *network.NetworkingConfig, _ *ocispec.Platform, _ string) (container.CreateResponse, error) {
	f.createdImageSeen = cfg.Image
	if f.createResp.ID == "" {
		f.createResp.ID = "ctr-fake-001"
	}
	if f.postInspect == nil {
		f.postInspect = &container.InspectResponse{
			ContainerJSONBase: &container.ContainerJSONBase{
				ID:    f.createResp.ID,
				Image: "sha256:" + strings.Repeat("1", 64),
			},
			Config: cfg,
		}
	}
	return f.createResp, nil
}

func (f *fakeDockerAPI) ContainerStart(context.Context, string, container.StartOptions) error {
	return nil
}

func (f *fakeDockerAPI) ContainerInspect(_ context.Context, _ string) (container.InspectResponse, error) {
	if f.postInspect == nil {
		return container.InspectResponse{}, errdefs.ErrNotFound
	}
	return *f.postInspect, nil
}

func (f *fakeDockerAPI) ContainerWait(context.Context, string, container.WaitCondition) (<-chan container.WaitResponse, <-chan error) {
	return nil, nil
}

func (f *fakeDockerAPI) ContainerKill(context.Context, string, string) error {
	return nil
}

func (f *fakeDockerAPI) ContainerRemove(_ context.Context, containerID string, _ container.RemoveOptions) error {
	f.removedIDs = append(f.removedIDs, containerID)
	return nil
}

func (f *fakeDockerAPI) ContainerLogs(context.Context, string, container.LogsOptions) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}

func (f *fakeDockerAPI) HTTPClient() *http.Client { return http.DefaultClient }
func (f *fakeDockerAPI) Close() error             { return nil }

const (
	regTestDBScope    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	regTestInstanceID = "mgr-reg-1"
)

func baseHardenedSpec(img string, netMode string) ContainerSpec {
	return ContainerSpec{
		Name:       "sentriq-reg-test",
		Image:      img,
		Command:    []string{"/bin/true"},
		WorkingDir: "/work",
		Labels: LabelSpec{
			ExecutionID:   "11111111-1111-4111-8111-111111111111",
			WorkerID:      "reg-worker-1",
			AttemptNumber: 1,
			WorkerType:    "playwright",
			DBScope:       regTestDBScope,
			InstanceID:    regTestInstanceID,
		},
		Security:  DefaultSecurityConfig(netMode),
		Resources: DefaultResourcePolicy(),
	}
}

func TestRegressionNetworkIsolationEnforcement(t *testing.T) {
	ctx := context.Background()
	manifestDigest := strings.Repeat("a", 64)
	imgRef := "docker.io/library/alpine:3.21@sha256:" + manifestDigest
	cfgID := "sha256:" + strings.Repeat("1", 64)

	validImages := map[string]image.InspectResponse{
		"docker.io/library/alpine@sha256:" + manifestDigest: {
			ID:          cfgID,
			RepoDigests: []string{"alpine@sha256:" + manifestDigest},
		},
	}

	t.Run("reject_non_internal_network", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: map[string]network.Inspect{
				"sentriq-lab-targets": {Name: "sentriq-lab-targets", Driver: "bridge", Internal: false},
			},
			images: validImages,
		}
		rt, err := newDockerRuntimeWithClient(fake, "sentriq-lab-targets", ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		if err != nil {
			t.Fatalf("newDockerRuntimeWithClient: %v", err)
		}
		if _, err := rt.CreateContainer(ctx, baseHardenedSpec(imgRef, "sentriq-lab-targets")); !errors.Is(err, ErrSecurityPolicyViolation) {
			t.Fatalf("expected ErrSecurityPolicyViolation for non-internal network, got %v", err)
		}
	})

	t.Run("reject_missing_network", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: map[string]network.Inspect{},
			images:   validImages,
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		if _, err := rt.CreateContainer(ctx, baseHardenedSpec(imgRef, DefaultWorkerInternalNetwork)); !errors.Is(err, ErrSecurityPolicyViolation) {
			t.Fatalf("expected ErrSecurityPolicyViolation for missing network, got %v", err)
		}
	})

	t.Run("allow_valid_internal_network", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: map[string]network.Inspect{
				DefaultWorkerInternalNetwork: {Name: DefaultWorkerInternalNetwork, Driver: "bridge", Internal: true},
			},
			images: validImages,
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		h, err := rt.CreateContainer(ctx, baseHardenedSpec(imgRef, DefaultWorkerInternalNetwork))
		if err != nil {
			t.Fatalf("expected internal network to succeed, got %v", err)
		}
		if h.ImageDigest != "sha256:"+manifestDigest {
			t.Fatalf("ImageDigest = %q, want sha256:%s", h.ImageDigest, manifestDigest)
		}
		if !fake.inspectNetCalled {
			t.Fatal("expected NetworkInspect to be called")
		}
	})

	t.Run("allow_network_none_without_network_inspect", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: map[string]network.Inspect{},
			images:   validImages,
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		sp := baseHardenedSpec(imgRef, NetworkNone)
		sp.Labels.WorkerType = "pdf_renderer"
		if _, err := rt.CreateContainer(ctx, sp); err != nil {
			t.Fatalf("expected network=none to succeed, got %v", err)
		}
		if fake.inspectNetCalled {
			t.Fatal("NetworkInspect should not be called for network=none")
		}
	})
}

func TestRegressionImageDigestVerification(t *testing.T) {
	ctx := context.Background()
	manifestHex := strings.Repeat("b", 64)
	configHex := strings.Repeat("c", 64)
	configID := "sha256:" + configHex
	validNet := map[string]network.Inspect{
		DefaultWorkerInternalNetwork: {Name: DefaultWorkerInternalNetwork, Driver: "bridge", Internal: true},
	}

	t.Run("reject_config_id_masquerading_as_manifest_digest", func(t *testing.T) {
		// Simulates classic overlay2 where resp.ID != RepoDigests manifest digest.
		fake := &fakeDockerAPI{
			networks: validNet,
			images: map[string]image.InspectResponse{
				"docker.io/library/alpine:3.21": {
					ID:          configID,
					RepoDigests: []string{"alpine@sha256:" + manifestHex},
				},
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		_, err := rt.CreateContainer(ctx, baseHardenedSpec("docker.io/library/alpine:3.21@sha256:"+configHex, DefaultWorkerInternalNetwork))
		if !errors.Is(err, ErrImageDigestMismatch) {
			t.Fatalf("expected ErrImageDigestMismatch when config ID masquerades as manifest digest, got %v", err)
		}
	})

	t.Run("reject_empty_repodigests_even_if_resp_id_matches", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: validNet,
			images: map[string]image.InspectResponse{
				"sentriq/worker-base@sha256:" + configHex: {
					ID:          configID,
					RepoDigests: nil,
				},
				"sentriq/worker-base:0.1.0": {
					ID:          configID,
					RepoDigests: nil,
				},
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		_, err := rt.CreateContainer(ctx, baseHardenedSpec("sentriq/worker-base:0.1.0@sha256:"+configHex, DefaultWorkerInternalNetwork))
		if !errors.Is(err, ErrImageDigestMismatch) {
			t.Fatalf("expected ErrImageDigestMismatch when RepoDigests is empty, got %v", err)
		}
	})

	t.Run("reject_repodigest_repository_mismatch", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: validNet,
			images: map[string]image.InspectResponse{
				"docker.io/library/alpine:3.21": {
					ID:          configID,
					RepoDigests: []string{"evil.example/attacker/alpine@sha256:" + manifestHex},
				},
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		_, err := rt.CreateContainer(ctx, baseHardenedSpec("docker.io/library/alpine:3.21@sha256:"+manifestHex, DefaultWorkerInternalNetwork))
		if !errors.Is(err, ErrImageDigestMismatch) {
			t.Fatalf("expected ErrImageDigestMismatch on RepoDigests repository mismatch, got %v", err)
		}
	})

	t.Run("docker_hub_normalization_never_passes_mutable_tag", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: validNet,
			images: map[string]image.InspectResponse{
				"docker.io/library/alpine:3.21": {
					ID:          configID,
					RepoDigests: []string{"alpine@sha256:" + manifestHex},
				},
			},
			postInspect: &container.InspectResponse{
				ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-fake-001", Image: configID},
				Config: &container.Config{
					Image: "alpine@sha256:" + manifestHex,
					Labels: map[string]string{
						LabelManaged:       LabelManagedValue,
						LabelComponent:     LabelComponentWorker,
						LabelExecutionID:   "11111111-1111-4111-8111-111111111111",
						LabelWorkerID:      "reg-worker-1",
						LabelAttemptNumber: "1",
						LabelWorkerType:    "playwright",
						LabelDBScope:       regTestDBScope,
						LabelInstanceID:    regTestInstanceID,
					},
				},
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		_, err := rt.CreateContainer(ctx, baseHardenedSpec("docker.io/library/alpine:3.21@sha256:"+manifestHex, DefaultWorkerInternalNetwork))
		if err != nil {
			t.Fatalf("expected normalized Docker Hub match to succeed, got %v", err)
		}
		if fake.createdImageSeen != "alpine@sha256:"+manifestHex {
			t.Fatalf("ContainerCreate received %q; must receive pinned @sha256 reference", fake.createdImageSeen)
		}
	})

	t.Run("post_create_mismatch_removes_container_fail_closed", func(t *testing.T) {
		fake := &fakeDockerAPI{
			networks: validNet,
			images: map[string]image.InspectResponse{
				"docker.io/library/alpine@sha256:" + manifestHex: {
					ID:          configID,
					RepoDigests: []string{"alpine@sha256:" + manifestHex},
				},
			},
			postInspect: &container.InspectResponse{
				ContainerJSONBase: &container.ContainerJSONBase{
					ID:    "ctr-tampered",
					Image: "sha256:" + strings.Repeat("f", 64),
				},
				Config: &container.Config{
					Image: "docker.io/library/alpine@sha256:" + manifestHex,
					Labels: map[string]string{
						LabelManaged:       LabelManagedValue,
						LabelComponent:     LabelComponentWorker,
						LabelExecutionID:   "11111111-1111-4111-8111-111111111111",
						LabelWorkerID:      "reg-worker-1",
						LabelAttemptNumber: "1",
						LabelWorkerType:    "playwright",
						LabelDBScope:       regTestDBScope,
						LabelInstanceID:    regTestInstanceID,
					},
				},
			},
		}
		fake.createResp = container.CreateResponse{ID: "ctr-tampered"}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(regTestDBScope, regTestInstanceID))
		_, err := rt.CreateContainer(ctx, baseHardenedSpec("docker.io/library/alpine:3.21@sha256:"+manifestHex, DefaultWorkerInternalNetwork))
		if !errors.Is(err, ErrImageDigestMismatch) {
			t.Fatalf("expected ErrImageDigestMismatch on post-create mismatch, got %v", err)
		}
		if len(fake.removedIDs) != 1 || fake.removedIDs[0] != "ctr-tampered" {
			t.Fatalf("expected tampered container removed fail-closed, removedIDs=%v", fake.removedIDs)
		}
	})
}

func TestRegressionDockerDaemonSecurityAndRealMTLS(t *testing.T) {
	t.Run("reject_DOCKER_HOST_env_bypass_on_NewDockerRuntime", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
		t.Setenv("SENTRIQ_DOCKER_HOST", "")
		t.Setenv("DOCKER_TLS_VERIFY", "")
		t.Setenv("SENTRIQ_DOCKER_TLS_VERIFY", "")
		if _, err := NewDockerRuntime(DockerRuntimeConfig{}); !errors.Is(err, ErrSecurityPolicyViolation) {
			t.Fatalf("expected ErrSecurityPolicyViolation on DOCKER_HOST tcp bypass, got %v", err)
		}
	})

	t.Run("reject_disallowed_schemes_and_tcp_without_tls", func(t *testing.T) {
		for _, host := range []string{
			"http://127.0.0.1:2375",
			"https://127.0.0.1:2376",
			"ssh://root@10.0.0.5",
			"tcp://127.0.0.1:2375",
		} {
			if _, err := NewDockerRuntime(DockerRuntimeConfig{DockerHost: host}); !errors.Is(err, ErrSecurityPolicyViolation) {
				t.Fatalf("host %q: expected ErrSecurityPolicyViolation, got %v", host, err)
			}
		}
		if _, err := NewDockerRuntime(DockerRuntimeConfig{
			DockerHost: "tcp://127.0.0.1:2376",
			TLSVerify:  true,
		}); !errors.Is(err, ErrSecurityPolicyViolation) {
			t.Fatalf("expected missing CertPath to fail with ErrSecurityPolicyViolation, got %v", err)
		}
	})

	t.Run("production_rejects_unvalidated_DOCKER_HOST_fallback", func(t *testing.T) {
		t.Setenv("SENTRIQ_DOCKER_HOST", "")
		t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
		if _, err := NewDockerRuntime(DockerRuntimeConfig{Production: true}); !errors.Is(err, ErrSecurityPolicyViolation) {
			t.Fatalf("expected production to reject DOCKER_HOST env fallback, got %v", err)
		}
	})

	t.Run("real_mtls_handshake_enforced_in_docker_sdk", func(t *testing.T) {
		srvCA, srvCert, cliDir1 := generateTestPKI(t, "127.0.0.1")
		_, _, cliDir2 := generateTestPKI(t, "127.0.0.1") // Different untrusted CA

		caPool := x509.NewCertPool()
		caPool.AddCert(srvCA)

		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Api-Version", "1.47")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		}))
		srv.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{srvCert},
			ClientCAs:    caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}
		srv.StartTLS()
		defer srv.Close()

		tcpHost := "tcp://" + strings.TrimPrefix(srv.URL, "https://")

		// Clear unrelated process env vars to ensure DockerRuntimeConfig alone configures mTLS.
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("DOCKER_TLS_VERIFY", "")
		t.Setenv("DOCKER_CERT_PATH", "")

		rtValid, err := NewDockerRuntime(DockerRuntimeConfig{
			DockerHost: tcpHost,
			TLSVerify:  true,
			CertPath:   cliDir1,
			Production: true,
		})
		if err != nil {
			t.Fatalf("NewDockerRuntime valid mTLS: %v", err)
		}
		defer func() { _ = rtValid.Close() }()

		status := rtValid.DaemonSecurityStatus()
		if !status.TLSApplied || status.InsecureSkipVerify || !status.APIVersionNegotiation || status.Scheme != "tcp" {
			t.Fatalf("unexpected DaemonSecurityStatus: %+v", status)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := rtValid.Ping(ctx); err != nil {
			t.Fatalf("expected mTLS Ping to succeed against verified daemon, got %v", err)
		}

		// Untrusted CA must fail TLS verification during real handshake!
		rtUntrusted, err := NewDockerRuntime(DockerRuntimeConfig{
			DockerHost: tcpHost,
			TLSVerify:  true,
			CertPath:   cliDir2,
			Production: true,
		})
		if err != nil {
			t.Fatalf("NewDockerRuntime untrusted CA init: %v", err)
		}
		defer func() { _ = rtUntrusted.Close() }()

		if err := rtUntrusted.Ping(ctx); err == nil {
			t.Fatal("expected mTLS Ping with untrusted CA to fail certificate verification")
		}
	})
}

func generateTestPKI(t *testing.T, ipHost string) (*x509.Certificate, tls.Certificate, string) {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sentriq-mtls-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: ipHost},
		IPAddresses:  []net.IP{net.ParseIP(ipHost)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("server cert: %v", err)
	}
	srvPair := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "sentriq-control-plane"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caTmpl, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("client cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600); err != nil {
		t.Fatalf("write cert.pem: %v", err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600); err != nil {
		t.Fatalf("write key.pem: %v", err)
	}
	_ = fmt.Sprintf("pki ready in %s", dir)
	return caCert, srvPair, dir
}
