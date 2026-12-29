package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
)

func sendRawConnect(t *testing.T, proxyAddr, authHeader, authority string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", authority, authority, authHeader)
	if _, err := conn.Write([]byte(reqStr)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Status
}

// TestGitHubProxyDNSPinningRebindingAndSSRF verifies that SENTRIQ's actual egress-proxy
// enforces DNS pinning, mixed-response fail-closed rejection, redirect target DNS revalidation,
// and SSRF blocking at the real proxy CONNECT / HTTP boundary.
func TestGitHubProxyDNSPinningRebindingAndSSRF(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	store := lease.NewStore(pol, nil)
	execID := "77777777-7777-4777-8777-777777777777"
	token := "gh-proxy-dns-token-123456"
	if _, err := store.Register(lease.RegisterRequest{
		ExecutionID:       execID,
		Token:             token,
		AllowedHosts:      []string{"api.github.com", "codeload.github.com"},
		IncludePaths:      []string{"/*"},
		AllowedMethods:    []string{"GET", "HEAD"},
		MaxRequestsPerSec: 100,
		TTLSeconds:        600,
	}); err != nil {
		t.Fatalf("Register lease: %v", err)
	}

	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte(execID+":"+token))

	var mu sync.Mutex
	var dialedTargets []string
	var dialCount atomic.Int32
	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"api.github.com":      {netip.MustParseAddr("140.82.121.6")},
			"codeload.github.com": {netip.MustParseAddr("140.82.121.9")},
		},
	}

	srv, err := NewServer(Config{
		Store:          store,
		Resolver:       resolver,
		Notifier:       &recordingNotifier{},
		Audit:          &memAuditSink{},
		DisableSNICheck: true, // Focus strictly on CONNECT DNS pinning / SSRF enforcement.
		DialRawForTest: func(_ context.Context, _, pinnedIPPort string) (net.Conn, error) {
			dialCount.Add(1)
			mu.Lock()
			dialedTargets = append(dialedTargets, pinnedIPPort)
			mu.Unlock()
			c1, c2 := net.Pipe()
			go func() {
				time.Sleep(10 * time.Millisecond)
				_ = c2.Close()
			}()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxyHTTP := httptest.NewServer(srv)
	defer proxyHTTP.Close()
	proxyAddr := strings.TrimPrefix(proxyHTTP.URL, "http://")

	// 1. Initial public DNS resolves to validated pinned IP 140.82.121.6:443.
	code, status := sendRawConnect(t, proxyAddr, authHeader, "api.github.com:443")
	if code != http.StatusOK {
		t.Fatalf("expected 200 Connection Established for public api.github.com, got %d (%s)", code, status)
	}
	mu.Lock()
	gotFirst := append([]string(nil), dialedTargets...)
	mu.Unlock()
	if len(gotFirst) != 1 || gotFirst[0] != "140.82.121.6:443" {
		t.Fatalf("expected pinned dial to 140.82.121.6:443, got %v", gotFirst)
	}

	// 2. DNS rebinding: api.github.com flips from public -> private (10.0.0.15) and link-local (169.254.169.254).
	for _, reboundIP := range []string{"10.0.0.15", "169.254.169.254", "127.0.0.1"} {
		resolver.mu.Lock()
		resolver.records["api.github.com"] = []netip.Addr{netip.MustParseAddr(reboundIP)}
		resolver.mu.Unlock()
		before := dialCount.Load()
		code, _ = sendRawConnect(t, proxyAddr, authHeader, "api.github.com:443")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on DNS rebind to %s, got %d", reboundIP, code)
		}
		if dialCount.Load() != before {
			t.Fatalf("proxy MUST NOT dial rebounded forbidden IP %s", reboundIP)
		}
	}

	// 3. Mixed DNS response (public + private / link-local / loopback) MUST fail closed.
	for _, mixed := range [][]netip.Addr{
		{netip.MustParseAddr("140.82.121.6"), netip.MustParseAddr("169.254.169.254")},
		{netip.MustParseAddr("140.82.121.6"), netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("140.82.121.6"), netip.MustParseAddr("10.0.0.5")},
	} {
		resolver.mu.Lock()
		resolver.records["api.github.com"] = mixed
		resolver.mu.Unlock()
		before := dialCount.Load()
		code, _ = sendRawConnect(t, proxyAddr, authHeader, "api.github.com:443")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on mixed DNS %v, got %d", mixed, code)
		}
		if dialCount.Load() != before {
			t.Fatalf("proxy MUST NOT dial any IP on mixed DNS response %v", mixed)
		}
	}

	// 4. Redirect target host codeload.github.com whose DNS flips to private/link-local.
	resolver.mu.Lock()
	resolver.records["codeload.github.com"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	resolver.mu.Unlock()
	before := dialCount.Load()
	code, _ = sendRawConnect(t, proxyAddr, authHeader, "codeload.github.com:443")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 when redirect host codeload.github.com resolves to metadata IP, got %d", code)
	}
	if dialCount.Load() != before {
		t.Fatal("proxy MUST NOT dial metadata IP for codeload.github.com")
	}

	// 5. Direct SSRF targets & disallowed hosts blocked before dialing.
	for _, forbiddenAuth := range []string{
		"169.254.169.254:443",
		"127.0.0.1:443",
		"10.0.0.1:443",
		"192.168.1.10:443",
		"evil.invalid:443",
	} {
		before = dialCount.Load()
		code, _ = sendRawConnect(t, proxyAddr, authHeader, forbiddenAuth)
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 for forbidden CONNECT target %s, got %d", forbiddenAuth, code)
		}
		if dialCount.Load() != before {
			t.Fatalf("proxy MUST NOT dial forbidden target %s", forbiddenAuth)
		}
	}

	// 6. Plain HTTP forward SSRF request to metadata endpoint blocked.
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	reqHTTP.Header.Set("Proxy-Authorization", authHeader)
	recHTTP := httptest.NewRecorder()
	srv.ServeHTTP(recHTTP, reqHTTP)
	if recHTTP.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for HTTP metadata SSRF request, got %d", recHTTP.Code)
	}
	_ = errors.Is
}
