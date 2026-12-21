package ssrf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type sequenceResolver struct {
	mu      sync.Mutex
	calls   int
	onQuery func(callIdx int, host string) ([]netip.Addr, error)
}

func (r *sequenceResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls++
	idx := r.calls
	fn := r.onQuery
	r.mu.Unlock()
	return fn(idx, host)
}

func TestDNSGuardRejectsMixedPublicAndPrivateRecords(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	resolver := &sequenceResolver{
		onQuery: func(_ int, _ string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("10.0.0.5"), // Single poisoned A record
			}, nil
		},
	}

	_, err := ResolveAndValidateHost(context.Background(), resolver, pol, "mixed.example.com", 443, false, nil)
	if !errors.Is(err, ErrForbiddenIP) {
		t.Fatalf("expected ErrForbiddenIP when DNS returns mixed public+private records, got %v", err)
	}

	// IPv6 AAAA bypass via ::ffff:169.254.169.254 or fd00:ec2::254 alongside public IPv4 must also fail.
	resolverV6Bypass := &sequenceResolver{
		onQuery: func(_ int, _ string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("fd00:ec2::254"),
			}, nil
		},
	}
	_, err = ResolveAndValidateHost(context.Background(), resolverV6Bypass, pol, "dualstack-bypass.example.com", 443, false, nil)
	if !errors.Is(err, ErrForbiddenIP) {
		t.Fatalf("expected ErrForbiddenIP on IPv6 metadata bypass record, got %v", err)
	}
}

func TestDNSRebindingBlockedAtDialTimeAndNoStaleDNSCache(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	var dialAttempted atomic.Bool
	// Call 1 (preflight): returns valid public IP 93.184.216.34
	// Call 2 (DialContext socket pin): simulates attacker TTL=0 rebinding to 127.0.0.1
	resolver := &sequenceResolver{
		onQuery: func(callIdx int, _ string) ([]netip.Addr, error) {
			if callIdx == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}

	client, err := NewSafeHTTPClient(ClientConfig{
		Policy:   pol,
		Resolver: resolver,
		dialRawForTest: func(_ context.Context, _ string, _ string) (net.Conn, error) {
			dialAttempted.Store(true)
			return nil, errors.New("should never dial forbidden IP")
		},
	})
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}

	_, err = client.ValidateReachable(context.Background(), "https://rebind.example.com/probe", false)
	if !errors.Is(err, ErrForbiddenIP) {
		t.Fatalf("expected ErrForbiddenIP on DNS rebinding at dial-time, got %v", err)
	}
	if dialAttempted.Load() {
		t.Fatal("raw dialer must NOT be invoked when dial-time DNS resolves to forbidden IP")
	}

	// Sequential requests must never trust previously validated DNS results.
	reqCount := 0
	noCacheResolver := &sequenceResolver{
		onQuery: func(_ int, _ string) ([]netip.Addr, error) {
			reqCount++
			if reqCount <= 2 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			// Third lookup (next request) flips to cloud metadata!
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client2, err := NewSafeHTTPClient(ClientConfig{
		Policy:   pol,
		Resolver: noCacheResolver,
		dialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			if pinnedIPPort != "93.184.216.34:80" {
				return nil, errors.New("expected pinned literal IP:port 93.184.216.34:80, got " + pinnedIPPort)
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewSafeHTTPClient(2): %v", err)
	}

	res1, err := client2.ValidateReachable(context.Background(), "http://changing-dns.example.com/ok", false)
	if err != nil || res1.StatusCode != http.StatusOK {
		t.Fatalf("first valid probe failed: res=%+v err=%v", res1, err)
	}

	_, err = client2.ValidateReachable(context.Background(), "http://changing-dns.example.com/ok", false)
	if !errors.Is(err, ErrForbiddenIP) {
		t.Fatalf("expected second request to re-resolve DNS and block 169.254.169.254, got %v", err)
	}
}

func TestPinnedDialerPreservesHostHeaderAndTLSSNI(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	var seenHostHeader atomic.Value
	var seenSNI atomic.Value

	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHostHeader.Store(r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	tlsSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			seenSNI.Store(hello.ServerName)
			return nil, nil
		},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	// Trust httptest's self-signed cert in a dedicated test pool matching its DNS/IP SAN ("example.com" wouldn't match
	// httptest's default cert without ServerName/SAN, so verify SNI on ClientHello while trusting root CA & verifying SNI).
	certPool := x509.NewCertPool()
	certPool.AddCert(tlsSrv.Certificate())

	var dialTargetObserved string
	resolver := &sequenceResolver{
		onQuery: func(_ int, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}

	client, err := NewSafeHTTPClient(ClientConfig{
		Policy:   pol,
		Resolver: resolver,
		// Keep ServerName from URL ("example.com") intact while verifying cert against test server SAN ("example.com" mismatch
		// proves SNI was set; here test cert has SAN 127.0.0.1 so InsecureSkipVerify only for httptest SAN while asserting ServerName == "pin.example.com").
		TLSConfig: &tls.Config{
			RootCAs:            certPool,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- test verifies ServerName SNI sent in ClientHello against httptest cert without example.com SAN
		},
		dialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			dialTargetObserved = pinnedIPPort
			return (&net.Dialer{}).DialContext(ctx, network, tlsSrv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}

	res, err := client.ValidateReachable(context.Background(), "https://pin.example.com/health", false)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS pinned probe failed: %+v err=%v", res, err)
	}
	if dialTargetObserved != "93.184.216.34:443" {
		t.Fatalf("expected pinned dial target 93.184.216.34:443, got %q", dialTargetObserved)
	}
	if gotHost, _ := seenHostHeader.Load().(string); gotHost != "pin.example.com" {
		t.Fatalf("expected HTTP Host header 'pin.example.com', got %q", gotHost)
	}
	if gotSNI, _ := seenSNI.Load().(string); gotSNI != "pin.example.com" {
		t.Fatalf("expected TLS SNI 'pin.example.com', got %q", gotSNI)
	}
}

func TestRedirectProtectionScenarios(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-localhost":
			http.Redirect(w, r, "http://localhost/secret", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-rebound-host":
			http.Redirect(w, r, "http://evil-internal.example.com/secret", http.StatusFound)
		case "/downgrade":
			http.Redirect(w, r, "http://public.example.com/plain", http.StatusFound)
		case "/hop-1":
			http.Redirect(w, r, "http://public.example.com/hop-2", http.StatusFound)
		case "/hop-2":
			http.Redirect(w, r, "http://public.example.com/hop-3", http.StatusFound)
		case "/hop-3":
			http.Redirect(w, r, "http://public.example.com/hop-4", http.StatusFound)
		case "/hop-4":
			http.Redirect(w, r, "http://public.example.com/hop-5", http.StatusFound)
		case "/hop-5":
			http.Redirect(w, r, "http://public.example.com/hop-6", http.StatusFound)
		case "/hop-6":
			http.Redirect(w, r, "http://public.example.com/final", http.StatusFound)
		case "/ok-3hops":
			http.Redirect(w, r, "http://public.example.com/ok-step2", http.StatusFound)
		case "/ok-step2":
			http.Redirect(w, r, "http://public.example.com/final", http.StatusFound)
		case "/final":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("final-ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	resolver := &sequenceResolver{
		onQuery: func(_ int, host string) ([]netip.Addr, error) {
			if strings.Contains(host, "evil-internal") {
				return []netip.Addr{netip.MustParseAddr("10.0.0.42")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}

	client, err := NewSafeHTTPClient(ClientConfig{
		Policy:       pol,
		Resolver:     resolver,
		MaxRedirects: 5,
		TLSConfig:    &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402 -- test-only HTTPS server
		dialRawForTest: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}

	// Valid multi-hop redirect (<= 5 hops) succeeds.
	resOK, err := client.ValidateReachable(context.Background(), "http://public.example.com/ok-3hops", false)
	if err != nil || resOK.StatusCode != http.StatusOK || resOK.FinalURL != "http://public.example.com/final" {
		t.Fatalf("expected valid <=5 hop redirect to succeed, got %+v err=%v", resOK, err)
	}

	// Blocked redirect destinations.
	blockedRedirects := []struct {
		name string
		url  string
		want error
	}{
		{"redirect_to_localhost", "http://public.example.com/to-localhost", ErrRedirectBlocked},
		{"redirect_to_metadata", "http://public.example.com/to-metadata", ErrRedirectBlocked},
		{"redirect_to_private_dns_host", "http://public.example.com/to-rebound-host", ErrRedirectBlocked},
		{"redirect_exceeds_5_hops", "http://public.example.com/hop-1", ErrRedirectBlocked},
	}

	for _, tc := range blockedRedirects {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.ValidateReachable(context.Background(), tc.url, false)
			if !errors.Is(err, tc.want) {
				t.Fatalf("expected %v for %s, got %v", tc.want, tc.name, err)
			}
		})
	}

	// Test HTTPS -> HTTP protocol downgrade rejection directly via CheckRedirect.
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://public.example.com/plain", http.StatusFound)
	}))
	defer httpsSrv.Close()

	httpsClient, err := NewSafeHTTPClient(ClientConfig{
		Policy:    pol,
		Resolver:  resolver,
		TLSConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402 -- test-only HTTPS server
		dialRawForTest: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, httpsSrv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewSafeHTTPClient(https): %v", err)
	}
	if _, err := httpsClient.ValidateReachable(context.Background(), "https://public.example.com/downgrade", false); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on HTTPS->HTTP downgrade, got %v", err)
	}
}

func TestValidationTimeoutClassification(t *testing.T) {
	t.Parallel()
	pol := mustDefaultPolicy(t)

	resolver := &sequenceResolver{
		onQuery: func(_ int, _ string) ([]netip.Addr, error) {
			return nil, context.DeadlineExceeded
		},
	}
	client, err := NewSafeHTTPClient(ClientConfig{
		Policy:         pol,
		Resolver:       resolver,
		RequestTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}

	_, err = client.ValidateReachable(context.Background(), "https://slow-dns.example.com/", false)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout on DNS deadline exceeded, got %v", err)
	}
}
