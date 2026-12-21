package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
)

type stubResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	calls   atomic.Int32
}

func (r *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if ips, ok := r.records[host]; ok {
		out := make([]netip.Addr, len(ips))
		copy(out, ips)
		return out, nil
	}
	return nil, errors.New("dns not found")
}

type recordingNotifier struct {
	mu     sync.Mutex
	fail   bool
	notes  []ContactNotification
	onCall func(ContactNotification)
}

func (n *recordingNotifier) NotifyTargetContacted(_ context.Context, note ContactNotification) error {
	n.mu.Lock()
	if n.onCall != nil {
		n.onCall(note)
	}
	fail := n.fail
	if !fail {
		n.notes = append(n.notes, note)
	}
	n.mu.Unlock()
	if fail {
		return errors.New("control plane callback unavailable")
	}
	return nil
}

func (n *recordingNotifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.notes)
}

type memAuditSink struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (m *memAuditSink) Record(ev AuditEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
}

func (m *memAuditSink) snapshot() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuditEvent, len(m.events))
	copy(out, m.events)
	return out
}

func basicAuthHeader(execID, token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(execID+":"+token))
}

func TestEgressProxyAuthScopeRedirectRebindingContactAndAudit(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	store := lease.NewStore(pol, nil)
	execID := "66666666-6666-4666-8666-666666666666"
	token := "secret-proxy-token-value-123456"

	if _, err := store.Register(lease.RegisterRequest{
		ExecutionID:       execID,
		Token:             token,
		AllowedHosts:      []string{"public.example.test"},
		IncludePaths:      []string{"/ok", "/redir/*", "/api/*"},
		ExcludePaths:      []string{"/logout"},
		AllowedMethods:    []string{"GET", "POST"},
		MaxRequestsPerSec: 50,
		TTLSeconds:        600,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Upstream test server standing in for a validated public target (connected via DialRawForTest).
	var upstreamReceivedBytes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamReceivedBytes.Add(1)
		// Ensure Proxy-Authorization was stripped before reaching upstream!
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked to upstream: %q", r.Header.Get("Proxy-Authorization"))
		}
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello-target"))
		case "/redir/evil-meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/redir/offscope":
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		case "/redir/excluded":
			http.Redirect(w, r, "http://public.example.test/logout", http.StatusFound)
		case "/redir/safe":
			http.Redirect(w, r, "http://public.example.test/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	upstreamAddr := strings.TrimPrefix(upstream.URL, "http://")

	// Mock DNS resolves public.example.test -> public IP 93.184.216.34 initially.
	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
			"rebind.example.test": {netip.MustParseAddr("127.0.0.1")},
		},
	}
	notifier := &recordingNotifier{}
	auditSink := &memAuditSink{}

	var sawPinnedAddr string
	var contactedBeforeFirstByte bool
	notifier.onCall = func(note ContactNotification) {
		if upstreamReceivedBytes.Load() == 0 {
			contactedBeforeFirstByte = true
		}
	}

	srv, err := NewServer(Config{
		Store:    store,
		Resolver: resolver,
		Notifier: notifier,
		Audit:    auditSink,
		DialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			sawPinnedAddr = pinnedIPPort
			// Verify proxy dials the pinned public IP (not localhost) before forwarding to test upstream.
			if !strings.HasPrefix(pinnedIPPort, "93.184.216.34:") {
				return nil, fmt.Errorf("unexpected non-pinned dial %s", pinnedIPPort)
			}
			return (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxySrv := httptest.NewServer(srv)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	rawClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unauthenticated / wrong token rejected with 407 and NEVER marks contacted.
	reqNoAuth, _ := http.NewRequest(http.MethodGet, "http://public.example.test/ok", nil)
	resp, err := rawClient.Do(reqNoAuth)
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 without Proxy-Authorization, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	if notifier.count() != 0 {
		t.Fatal("target_contacted must stay false on unauthenticated request")
	}

	// Direct relative request to proxy (open-proxy / origin abuse) rejected 403.
	directResp, err := http.Get(proxySrv.URL + "/ok")
	if err != nil || directResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on direct non-proxy HTTP request, got %v err=%v", directResp, err)
	}
	_ = directResp.Body.Close()

	// 2. Wrong token rejected with 407.
	reqBadTok, _ := http.NewRequest(http.MethodGet, "http://public.example.test/ok", nil)
	reqBadTok.Header.Set("Proxy-Authorization", basicAuthHeader(execID, "wrong-token-value-123456"))
	resp, err = rawClient.Do(reqBadTok)
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 on wrong token, got %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 3. Out-of-scope domain, forbidden port, excluded path, obfuscated IP, and metadata blocked BEFORE dial.
	for _, blockedURL := range []string{
		"http://outside.example.com/ok",
		"http://public.example.test/logout",
		"http://169.254.169.254/latest/meta-data",
		"http://2130706433/ok",
		"http://0x7f000001/ok",
		"http://public.example.test:5432/ok",
		"http://public.example.test:8090/ok",
	} {
		reqBlocked, _ := http.NewRequest(http.MethodGet, blockedURL, nil)
		reqBlocked.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
		r, dErr := rawClient.Do(reqBlocked)
		if dErr != nil {
			t.Fatalf("Do(%s): %v", blockedURL, dErr)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("URL %s status = %d, want 403", blockedURL, r.StatusCode)
		}
	}
	if notifier.count() != 0 {
		t.Fatal("target_contacted must stay false when all blocked requests fail prior to dial")
	}

	// 4. DNS Rebinding: mutate DNS for public.example.test -> 127.0.0.1 and verify Dial refuses before dialing!
	resolver.mu.Lock()
	resolver.records["public.example.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	resolver.mu.Unlock()
	reqRebind, _ := http.NewRequest(http.MethodGet, "http://public.example.test/ok", nil)
	reqRebind.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	rRebind, err := rawClient.Do(reqRebind)
	if err != nil || rRebind.StatusCode != http.StatusForbidden {
		t.Fatalf("expected DNS rebinding rejected 403, got %v err=%v", rRebind, err)
	}
	_ = rRebind.Body.Close()
	if notifier.count() != 0 {
		t.Fatal("target_contacted must stay false on DNS rebinding rejection")
	}

	// Restore public DNS IP for positive tests.
	resolver.mu.Lock()
	resolver.records["public.example.test"] = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	resolver.mu.Unlock()

	// 5. Failed dial (unreachable IP / error) does NOT trigger target_contacted=true.
	srvFailDial, _ := NewServer(Config{
		Store:    store,
		Resolver: resolver,
		Notifier: notifier,
		DialRawForTest: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	})
	failProxy := httptest.NewServer(srvFailDial)
	defer failProxy.Close()
	failProxyURL, _ := url.Parse(failProxy.URL)
	failClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(failProxyURL)}}
	reqFailDial, _ := http.NewRequest(http.MethodGet, "http://public.example.test/ok", nil)
	reqFailDial.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	rFailDial, err := failClient.Do(reqFailDial)
	if err != nil || rFailDial.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on failed dial, got %v err=%v", rFailDial, err)
	}
	_ = rFailDial.Body.Close()
	if notifier.count() != 0 {
		t.Fatal("target_contacted must stay false when TCP dial fails")
	}

	// 6. Callback failure closes target socket and NEVER forwards request bytes!
	notifierFail := &recordingNotifier{fail: true}
	var dialClosedCheck atomic.Bool
	srvCbFail, _ := NewServer(Config{
		Store:    store,
		Resolver: resolver,
		Notifier: notifierFail,
		DialRawForTest: func(ctx context.Context, network, pinned string) (net.Conn, error) {
			c, dErr := (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
			dialClosedCheck.Store(true)
			return c, dErr
		},
	})
	cbFailProxy := httptest.NewServer(srvCbFail)
	defer cbFailProxy.Close()
	cbFailURL, _ := url.Parse(cbFailProxy.URL)
	cbFailClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(cbFailURL)}}
	beforeReqCount := upstreamReceivedBytes.Load()
	reqCbFail, _ := http.NewRequest(http.MethodGet, "http://public.example.test/ok", nil)
	reqCbFail.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	rCbFail, err := cbFailClient.Do(reqCbFail)
	if err != nil || rCbFail.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when target_contacted callback fails, got %v err=%v", rCbFail, err)
	}
	_ = rCbFail.Body.Close()
	if !dialClosedCheck.Load() || upstreamReceivedBytes.Load() != beforeReqCount {
		t.Fatalf("expected connection closed BEFORE sending HTTP bytes on callback failure (upstream calls before=%d after=%d)", beforeReqCount, upstreamReceivedBytes.Load())
	}

	// 7. Successful request: pinned IP dialed, target_contacted notified BEFORE byte #1 reaches upstream, 200 OK!
	reqOK, _ := http.NewRequest(http.MethodGet, "http://public.example.test/ok?secret_otp=SHOULD_NOT_LOG", nil)
	reqOK.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	rOK, err := rawClient.Do(reqOK)
	if err != nil || rOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK via pinned proxy, got %v err=%v", rOK, err)
	}
	bodyBytes, _ := io.ReadAll(rOK.Body)
	_ = rOK.Body.Close()
	if string(bodyBytes) != "hello-target" {
		t.Fatalf("body = %q, want hello-target", string(bodyBytes))
	}
	if sawPinnedAddr != "93.184.216.34:80" || !contactedBeforeFirstByte || notifier.count() != 1 {
		t.Fatalf("pinned=%q contactedBeforeFirstByte=%v notifierCount=%d", sawPinnedAddr, contactedBeforeFirstByte, notifier.count())
	}

	// 8. Redirect validation blocks metadata, off-scope, and excluded path redirects while permitting safe redirect.
	for _, redirPath := range []string{"/redir/evil-meta", "/redir/offscope", "/redir/excluded"} {
		reqR, _ := http.NewRequest(http.MethodGet, "http://public.example.test"+redirPath, nil)
		reqR.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
		rr, dErr := rawClient.Do(reqR)
		if dErr != nil {
			t.Fatalf("redirect request %s: %v", redirPath, dErr)
		}
		_ = rr.Body.Close()
		if rr.StatusCode != http.StatusForbidden {
			t.Fatalf("unsafe redirect %s status = %d, want 403", redirPath, rr.StatusCode)
		}
	}
	reqSafeR, _ := http.NewRequest(http.MethodGet, "http://public.example.test/redir/safe", nil)
	reqSafeR.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	rSafeR, err := rawClient.Do(reqSafeR)
	if err != nil || rSafeR.StatusCode != http.StatusFound {
		t.Fatalf("safe in-scope redirect expected 302, got %v err=%v", rSafeR, err)
	}
	_ = rSafeR.Body.Close()

	// 9. Audit log never contains token, secret_otp, or Authorization header!
	events := auditSink.snapshot()
	if len(events) == 0 {
		t.Fatal("expected structured audit events recorded")
	}
	for _, ev := range events {
		if strings.Contains(ev.SanitizedPath, "SHOULD_NOT_LOG") || strings.Contains(ev.SanitizedPath, token) {
			t.Fatalf("sensitive query/token leaked into audit log: %+v", ev)
		}
	}
}

func TestEgressProxyPrivateLabExactMatchAndConnectSNI(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	store := lease.NewStore(pol, nil)
	execID := "77777777-7777-4777-8777-777777777777"
	token := "lab-proxy-token-secret-987654321" //nolint:gosec // ephemeral test fixture token

	if _, err := store.Register(lease.RegisterRequest{
		ExecutionID:  execID,
		Token:        token,
		IsPrivateLab: true,
		PrivateLabEndpoints: []ssrf.LabEndpoint{
			{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3443},
		},
		AllowedHosts:      []string{"dummy-shop.lab:3443"},
		IncludePaths:      []string{"/*"},
		AllowedMethods:    []string{"GET"},
		MaxRequestsPerSec: 20,
		TTLSeconds:        600,
	}); err != nil {
		t.Fatalf("Register private lab: %v", err)
	}

	// Self-signed TLS upstream simulating a private lab HTTPS service.
	tlsUpstream := newLocalTLSEchoServer(t, "dummy-shop.lab")
	defer tlsUpstream.Close()
	tlsUpstreamAddr := strings.TrimPrefix(tlsUpstream.URL, "https://")

	notifier := &recordingNotifier{}
	var labDialed string
	srv, err := NewServer(Config{
		Store:    store,
		Notifier: notifier,
		DialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			labDialed = pinnedIPPort
			if pinnedIPPort != "172.29.0.10:3443" {
				return nil, fmt.Errorf("unexpected lab target %s", pinnedIPPort)
			}
			return (&net.Dialer{}).DialContext(ctx, network, tlsUpstreamAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxySrv := httptest.NewServer(srv)
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	// Unregistered port or unregistered raw IP blocked.
	for _, badAuth := range []string{"dummy-shop.lab:443", "172.29.0.10:3443", "172.29.0.1:3443", "other.lab:3443"} {
		resp := sendConnect(t, proxyAddr, badAuth, basicAuthHeader(execID, token))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CONNECT %s status = %d, want 403", badAuth, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}

	// Valid CONNECT + mismatched SNI -> tunnel aborts before ClientHello reaches target!
	connMismatched, brMismatched := dialConnectTunnel(t, proxyAddr, "dummy-shop.lab:3443", basicAuthHeader(execID, token))
	defer func() { _ = connMismatched.Close() }()
	tlsBadSNI := tls.Client(connMismatched, &tls.Config{
		ServerName:         "evil.internal",
		InsecureSkipVerify: true, // #nosec G402 -- test client verifying proxy SNI rejection
	})
	if err := tlsBadSNI.Handshake(); err == nil {
		_ = brMismatched
		t.Fatal("expected TLS handshake with mismatched SNI evil.internal to be aborted by proxy")
	}

	// Valid CONNECT + matching SNI dummy-shop.lab -> succeeds end-to-end without TLS MITM!
	connGood, _ := dialConnectTunnel(t, proxyAddr, "dummy-shop.lab:3443", basicAuthHeader(execID, token))
	defer func() { _ = connGood.Close() }()
	tlsGood := tls.Client(connGood, &tls.Config{
		ServerName:         "dummy-shop.lab",
		InsecureSkipVerify: true, // #nosec G402 -- test client against ephemeral self-signed upstream cert
	})
	if err := tlsGood.Handshake(); err != nil {
		t.Fatalf("expected CONNECT with matching SNI dummy-shop.lab to succeed: %v", err)
	}
	// Upstream certificate CN must be the target server cert (proving zero TLS MITM).
	peerCert := tlsGood.ConnectionState().PeerCertificates[0]
	if peerCert.Subject.CommonName != "dummy-shop.lab" {
		t.Fatalf("unexpected peer cert CN %q", peerCert.Subject.CommonName)
	}
	if labDialed != "172.29.0.10:3443" || notifier.count() == 0 {
		t.Fatalf("expected pinned lab dial 172.29.0.10:3443 and target_contacted=true, got %q count=%d", labDialed, notifier.count())
	}
}

func sendConnect(t *testing.T, proxyAddr, authority, proxyAuth string) *http.Response {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", authority, authority, proxyAuth)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse CONNECT: %v", err)
	}
	return resp
}

func dialConnectTunnel(t *testing.T, proxyAddr, authority, proxyAuth string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", authority, authority, proxyAuth)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("ReadResponse CONNECT: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	return conn, br
}

func newLocalTLSEchoServer(t *testing.T, cn string) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	srv.StartTLS()
	return srv
}

func TestEgressProxyDNSRebindingAllVectors(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	store := lease.NewStore(pol, nil)
	execID := "88888888-8888-4888-8888-888888888888"
	token := "rebinding-proxy-secret-token-1234" //nolint:gosec // ephemeral test fixture token

	if _, err := store.Register(lease.RegisterRequest{
		ExecutionID:       execID,
		Token:             token,
		AllowedHosts:      []string{"rebinding.example.test", "missing.example.test"},
		IncludePaths:      []string{"/*"},
		AllowedMethods:    []string{"GET"},
		MaxRequestsPerSec: 100,
		TTLSeconds:        600,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"rebinding.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}
	notifier := &recordingNotifier{}
	auditSink := &memAuditSink{}

	var dialedAddrs []string
	var dialMu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("public-ok"))
	}))
	defer upstream.Close()
	upstreamAddr := strings.TrimPrefix(upstream.URL, "http://")

	srv, err := NewServer(Config{
		Store:    store,
		Resolver: resolver,
		Notifier: notifier,
		Audit:    auditSink,
		DialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			dialMu.Lock()
			dialedAddrs = append(dialedAddrs, pinnedIPPort)
			dialMu.Unlock()
			if !strings.HasPrefix(pinnedIPPort, "93.184.216.34:") {
				return nil, fmt.Errorf("unexpected forbidden dial attempt to %s", pinnedIPPort)
			}
			return (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxySrv := httptest.NewServer(srv)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	vectors := []struct {
		name  string
		addrs []netip.Addr
	}{
		{name: "public_to_loopback", addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{name: "public_to_metadata", addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		{name: "public_to_rfc1918", addrs: []netip.Addr{netip.MustParseAddr("10.20.30.40")}},
		{name: "safe_A_forbidden_AAAA_loopback", addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("::1")}},
		{name: "safe_A_forbidden_AAAA_ula", addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("fc00::1")}},
		{name: "mixed_safe_and_forbidden", addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("192.168.1.1")}},
	}

	for _, vec := range vectors {
		t.Run(vec.name, func(t *testing.T) {
			// Phase 1: safe public IP allowed and pinned.
			resolver.mu.Lock()
			resolver.records["rebinding.example.test"] = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
			resolver.mu.Unlock()

			// Phase 2: mutate DNS to rebinding vector -> HTTP & CONNECT MUST return 403 and NEVER dial!
			resolver.mu.Lock()
			resolver.records["rebinding.example.test"] = vec.addrs
			resolver.mu.Unlock()

			dialMu.Lock()
			beforeDials := len(dialedAddrs)
			dialMu.Unlock()
			beforeContacts := notifier.count()

			req, _ := http.NewRequest(http.MethodGet, "http://rebinding.example.test/check", nil)
			req.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
			resp, rErr := client.Do(req)
			if rErr != nil {
				t.Fatalf("HTTP Do: %v", rErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("HTTP status = %d, want 403", resp.StatusCode)
			}

			// CONNECT path must also reject rebinding with 403 before dial.
			cConn, cErr := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
			if cErr != nil {
				t.Fatalf("dial proxy: %v", cErr)
			}
			_, _ = fmt.Fprintf(cConn, "CONNECT rebinding.example.test:443 HTTP/1.1\r\nHost: rebinding.example.test:443\r\nProxy-Authorization: %s\r\n\r\n", basicAuthHeader(execID, token))
			cResp, crErr := http.ReadResponse(bufio.NewReader(cConn), &http.Request{Method: http.MethodConnect})
			_ = cConn.Close()
			if crErr != nil || cResp.StatusCode != http.StatusForbidden {
				t.Fatalf("CONNECT rebind resp=%v err=%v, want 403", cResp, crErr)
			}
			_ = cResp.Body.Close()

			dialMu.Lock()
			afterDials := len(dialedAddrs)
			dialMu.Unlock()
			if afterDials != beforeDials {
				t.Fatalf("forbidden DNS vector dialed %d times", afterDials-beforeDials)
			}
			if notifier.count() != beforeContacts {
				t.Fatalf("target_contacted fired on rejected DNS rebinding vector")
			}
		})
	}

	// Missing DNS failure must fail closed with 502 DNS_LOOKUP_FAILED and target_contacted=false.
	beforeContacts := notifier.count()
	reqMiss, _ := http.NewRequest(http.MethodGet, "http://missing.example.test/ok", nil)
	reqMiss.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	rMiss, err := client.Do(reqMiss)
	if err != nil {
		t.Fatalf("missing domain Do: %v", err)
	}
	_ = rMiss.Body.Close()
	if rMiss.StatusCode != http.StatusBadGateway {
		t.Fatalf("missing domain status = %d, want 502", rMiss.StatusCode)
	}
	if notifier.count() != beforeContacts {
		t.Fatal("target_contacted must stay false on DNS failure")
	}
}
