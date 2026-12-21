package ssrf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func generateHostCertServer(t *testing.T, dnsNames []string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool
}

func TestProviderCompatibilityControlledDNSAndTLS(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	// Controlled DNS fixture covering all required providers (including NVIDIA NAT64 + IPv4,
	// dual-stack public IPv6 + IPv4, and custom configurable HTTPS endpoint).
	dnsFixture := staticAIResolver{
		"integrate.api.nvidia.com": {
			netip.MustParseAddr("64:ff9b::4b02:7177"),
			netip.MustParseAddr("64:ff9b::6353:8867"),
			netip.MustParseAddr("75.2.113.119"),
			netip.MustParseAddr("99.83.136.103"),
		},
		"api.openai.com": {
			netip.MustParseAddr("2606:4700:7::f3"),
			netip.MustParseAddr("172.66.0.243"),
		},
		"api.anthropic.com": {
			netip.MustParseAddr("2607:6bc0::10"),
			netip.MustParseAddr("160.79.104.10"),
		},
		"generativelanguage.googleapis.com": {
			netip.MustParseAddr("2001:4860:4840:400::"),
			netip.MustParseAddr("172.217.117.4"),
		},
		"openrouter.ai": {
			netip.MustParseAddr("2606:4700::6812:273"),
			netip.MustParseAddr("104.18.3.115"),
		},
		"custom-ai.vendor.example": {
			netip.MustParseAddr("2606:4700:4700::1111"),
			netip.MustParseAddr("93.184.216.34"),
		},
	}

	providers := []struct {
		id         string
		baseURL    string
		host       string
		wantPinned string
	}{
		{"nvidia", "https://integrate.api.nvidia.com/v1/models", "integrate.api.nvidia.com", "[64:ff9b::4b02:7177]:443"},
		{"openai", "https://api.openai.com/v1/models", "api.openai.com", "[2606:4700:7::f3]:443"},
		{"anthropic", "https://api.anthropic.com/v1/models", "api.anthropic.com", "[2607:6bc0::10]:443"},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/models", "generativelanguage.googleapis.com", "[2001:4860:4840:400::]:443"},
		{"openrouter", "https://openrouter.ai/api/v1/models", "openrouter.ai", "[2606:4700::6812:273]:443"},
		{"custom_https", "https://custom-ai.vendor.example/v1/models", "custom-ai.vendor.example", "[2606:4700:4700::1111]:443"},
	}

	// Register all providers through configuration without changing EgressPolicy implementation.
	baseEgress, err := NewEgressPolicy(EgressPolicyConfig{
		Mode:     EgressModePublicHTTPS,
		IPPolicy: pol,
	})
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	specs := make([]ProviderEndpointSpec, 0, len(providers))
	for _, p := range providers {
		specs = append(specs, ProviderEndpointSpec{ID: p.id, BaseURL: p.baseURL})
	}
	registry, err := NewProviderRegistry(baseEgress, specs...)
	if err != nil {
		t.Fatalf("NewProviderRegistry: %v", err)
	}

	for _, tc := range providers {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()
			prov, ok := registry.Lookup(tc.id)
			if !ok {
				t.Fatalf("provider %s not found in registry", tc.id)
			}

			var observedHost string
			var observedSNI string
			var observedPinned string

			srv, pool := generateHostCertServer(t, []string{tc.host}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observedHost = r.Host
				if r.TLS != nil {
					observedSNI = r.TLS.ServerName
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))

			client, err := NewCloudAIHTTPClient(ClientConfig{
				Policy:       pol,
				Resolver:     dnsFixture,
				AllowedHosts: prov.AllowedHosts,
				TLSConfig: &tls.Config{
					RootCAs:    pool,
					MinVersion: tls.VersionTLS12,
				},
				dialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
					observedPinned = pinnedIPPort
					return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				},
			})
			if err != nil {
				t.Fatalf("NewCloudAIHTTPClient(%s): %v", tc.id, err)
			}

			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.baseURL, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("CloudAIHTTPClient.Do(%s): %v", tc.id, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s status = %d, want 200", tc.id, resp.StatusCode)
			}
			if observedPinned != tc.wantPinned {
				t.Fatalf("%s pinned dial = %q, want %q", tc.id, observedPinned, tc.wantPinned)
			}
			if observedHost != tc.host || observedSNI != tc.host {
				t.Fatalf("%s host/SNI mismatch: host=%q sni=%q want=%q", tc.id, observedHost, observedSNI, tc.host)
			}

			// Verify strict TLS verification fails closed on wrong hostname cert.
			wrongCertSrv, wrongPool := generateHostCertServer(t, []string{"wrong.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			strictFailClient, err := NewCloudAIHTTPClient(ClientConfig{
				Policy:       pol,
				Resolver:     dnsFixture,
				AllowedHosts: prov.AllowedHosts,
				TLSConfig: &tls.Config{
					RootCAs:    wrongPool,
					MinVersion: tls.VersionTLS12,
				},
				dialRawForTest: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, wrongCertSrv.Listener.Addr().String())
				},
			})
			if err != nil {
				t.Fatalf("strictFailClient: %v", err)
			}
			req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.baseURL, nil)
			if _, err := strictFailClient.Do(req2); err == nil {
				t.Fatalf("%s expected TLS hostname verification failure", tc.id)
			} else {
				var polErr *PolicyError
				if !errors.As(err, &polErr) || polErr.Stage != StageTLS || polErr.ReasonCode != "TLS_VERIFICATION_FAILED" {
					t.Fatalf("%s expected StageTLS/TLS_VERIFICATION_FAILED, got %+v", tc.id, err)
				}
			}
		})
	}
}

func TestCloudAIProxyOnlyModeAndRedirectHostAllowlist(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	// RequireProxy=true without ProxyURL must fail closed (no direct bypass).
	if _, err := NewCloudAIHTTPClient(ClientConfig{
		Policy:       pol,
		RequireProxy: true,
	}); err == nil {
		t.Fatal("expected RequireProxy=true without ProxyURL to fail closed")
	}

	// Hostname allowlist blocks requests and redirects outside allowlisted host.
	srv, pool := generateHostCertServer(t, []string{"api.openai.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir-offhost" {
			http.Redirect(w, r, "https://other.public.example/steal", http.StatusFound)
			return
		}
		if r.URL.Path == "/redir-nat64-imds" {
			http.Redirect(w, r, "https://[64:ff9b::169.254.169.254]/latest", http.StatusFound)
			return
		}
		if r.URL.Path == "/redir-downgrade" {
			http.Redirect(w, r, "http://api.openai.com/plain", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	resolver := staticAIResolver{
		"api.openai.com":       {netip.MustParseAddr("2606:4700:7::f3")},
		"other.public.example": {netip.MustParseAddr("93.184.216.34")},
	}

	client, err := NewCloudAIHTTPClient(ClientConfig{
		Policy:       pol,
		Resolver:     resolver,
		AllowedHosts: []string{"api.openai.com"},
		TLSConfig:    &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		dialRawForTest: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewCloudAIHTTPClient: %v", err)
	}

	// Off-allowlist direct request rejected before dial.
	reqBadHost, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://other.public.example/v1/models", nil)
	if _, err := client.Do(reqBadHost); !errors.Is(err, ErrInvalidHostname) {
		t.Fatalf("expected ErrInvalidHostname for off-allowlist host, got %v", err)
	}

	// Redirects to off-allowlist host, NAT64-IMDS, and HTTP downgrade all blocked.
	for _, path := range []string{"/redir-offhost", "/redir-nat64-imds", "/redir-downgrade"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.openai.com"+path, nil)
		if _, err := client.Do(req); !errors.Is(err, ErrRedirectBlocked) {
			t.Fatalf("expected ErrRedirectBlocked for %s, got %v", path, err)
		}
	}

	// Proxy-only mode routes exclusively through explicit proxy and never attempts direct dial.
	var proxyCalled atomic.Bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			proxyCalled.Store(true)
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			cConn, _, hErr := hj.Hijack()
			if hErr != nil {
				return
			}
			upConn, dErr := (&net.Dialer{}).Dial("tcp", srv.Listener.Addr().String())
			if dErr != nil {
				_ = cConn.Close()
				return
			}
			_, _ = cConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() { _, _ = io.Copy(upConn, cConn); _ = upConn.Close() }()
			go func() { _, _ = io.Copy(cConn, upConn); _ = cConn.Close() }()
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxySrv.Close()

	proxiedClient, err := NewCloudAIHTTPClient(ClientConfig{
		Policy:       pol,
		AllowedHosts: []string{"api.openai.com"},
		ProxyURL:     proxySrv.URL,
		RequireProxy: true,
		TLSConfig:    &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatalf("NewCloudAIHTTPClient(proxy): %v", err)
	}
	reqProxied, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.openai.com/v1/models", nil)
	resp, err := proxiedClient.Do(reqProxied)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied request failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	if !proxyCalled.Load() {
		t.Fatal("expected request to route exclusively through configured proxy")
	}
}

func TestRealProviderConnectionsWhenCredentialsAvailable(t *testing.T) {
	pol := mustDefaultPolicy(t)
	client, err := NewCloudAIHTTPClient(ClientConfig{
		Policy:         pol,
		Resolver:       StdResolver{},
		RequestTimeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewCloudAIHTTPClient: %v", err)
	}

	type liveSpec struct {
		name   string
		envKey string
		url    string
		hdrFn  func(key string) (string, string)
	}
	specs := []liveSpec{
		{
			name:   "nvidia",
			envKey: "NVIDIA_API_KEY",
			url:    "https://integrate.api.nvidia.com/v1/models",
			hdrFn:  func(k string) (string, string) { return "Authorization", "Bearer " + k },
		},
		{
			name:   "openai",
			envKey: "OPENAI_API_KEY",
			url:    "https://api.openai.com/v1/models",
			hdrFn:  func(k string) (string, string) { return "Authorization", "Bearer " + k },
		},
		{
			name:   "anthropic",
			envKey: "ANTHROPIC_API_KEY",
			url:    "https://api.anthropic.com/v1/models",
			hdrFn:  func(k string) (string, string) { return "x-api-key", k },
		},
		{
			name:   "gemini",
			envKey: "GEMINI_API_KEY",
			url:    "https://generativelanguage.googleapis.com/v1beta/models",
			hdrFn:  func(k string) (string, string) { return "x-goog-api-key", k },
		},
		{
			name:   "openrouter",
			envKey: "OPENROUTER_API_KEY",
			url:    "https://openrouter.ai/api/v1/models",
			hdrFn:  func(k string) (string, string) { return "Authorization", "Bearer " + k },
		},
	}

	anyRun := false
	for _, s := range specs {
		key := strings.TrimSpace(os.Getenv(s.envKey))
		if key == "" {
			continue
		}
		anyRun = true
		t.Run(s.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, s.url, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			hk, hv := s.hdrFn(key)
			req.Header.Set(hk, hv)
			if s.name == "anthropic" {
				req.Header.Set("anthropic-version", "2023-06-01")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s live request failed: %v", s.name, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				t.Fatalf("%s live status = %d", s.name, resp.StatusCode)
			}
		})
	}
	if !anyRun {
		t.Skip("no live AI provider API credentials set in environment")
	}
}

func TestLiveProviderDNSAndTLSConnectivity(t *testing.T) {
	if os.Getenv("SENTRIQ_LIVE_EGRESS_TEST") != "1" {
		t.Skip("set SENTRIQ_LIVE_EGRESS_TEST=1 to run live DNS/TLS connectivity probe")
	}
	pol := mustDefaultPolicy(t)
	client, err := NewCloudAIHTTPClient(ClientConfig{
		Policy:         pol,
		Resolver:       StdResolver{},
		RequestTimeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewCloudAIHTTPClient: %v", err)
	}

	endpoints := []string{
		"https://integrate.api.nvidia.com/v1/models",
		"https://api.openai.com/v1/models",
		"https://api.anthropic.com/v1/models",
		"https://generativelanguage.googleapis.com/v1beta/models",
		"https://openrouter.ai/api/v1/models",
	}

	for _, u := range endpoints {
		t.Run(u, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("live egress request to %s failed: %v", u, err)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			t.Logf("%s -> HTTP %d (TLS verified, policy allowed)", u, resp.StatusCode)
		})
	}
}
