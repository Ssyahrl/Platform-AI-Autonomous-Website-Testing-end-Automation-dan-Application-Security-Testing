package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
)

func TestEgressProxyIPv6NAT64AndMixedDNSProtection(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	store := lease.NewStore(pol, nil)
	execID := "99999999-9999-4999-8999-999999999999"
	token := "ipv6-nat64-proxy-token-secret-1234" //nolint:gosec // ephemeral test fixture token

	if _, err := store.Register(lease.RegisterRequest{
		ExecutionID: execID,
		Token:       token,
		AllowedHosts: []string{
			"integrate.api.nvidia.com",
			"api.openai.com",
			"[2606:4700:4700::1111]",
			"mixed-v6.example.test",
		},
		IncludePaths:      []string{"/*"},
		AllowedMethods:    []string{"GET", "POST"},
		MaxRequestsPerSec: 50,
		TTLSeconds:        600,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	tlsUpstream := newLocalTLSEchoServer(t, "integrate.api.nvidia.com")
	defer tlsUpstream.Close()
	tlsAddr := strings.TrimPrefix(tlsUpstream.URL, "https://")

	var observedHostHdr string
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedHostHdr = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("v6-http-ok"))
	}))
	defer httpUpstream.Close()
	httpAddr := strings.TrimPrefix(httpUpstream.URL, "http://")

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"integrate.api.nvidia.com": {
				netip.MustParseAddr("64:ff9b::4b02:7177"),
				netip.MustParseAddr("75.2.113.119"),
			},
			"api.openai.com": {
				netip.MustParseAddr("2606:4700:7::f3"),
				netip.MustParseAddr("172.66.0.243"),
			},
			"mixed-v6.example.test": {
				netip.MustParseAddr("2606:4700:7::f3"),
				netip.MustParseAddr("64:ff9b::169.254.169.254"),
			},
		},
	}

	notifier := &recordingNotifier{}
	var lastPinned string
	srv, err := NewServer(Config{
		Store:    store,
		Resolver: resolver,
		Notifier: notifier,
		DialRawForTest: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			lastPinned = pinnedIPPort
			if strings.HasSuffix(pinnedIPPort, ":80") {
				return (&net.Dialer{}).DialContext(ctx, network, httpAddr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, tlsAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxySrv := httptest.NewServer(srv)
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")
	proxyURL, _ := url.Parse(proxySrv.URL)

	// 1. NVIDIA NAT64 CONNECT tunnel succeeds with matching SNI and zero TLS MITM.
	conn, _ := dialConnectTunnel(t, proxyAddr, "integrate.api.nvidia.com:443", basicAuthHeader(execID, token))
	defer func() { _ = conn.Close() }()
	tlsClient := tls.Client(conn, &tls.Config{
		ServerName:         "integrate.api.nvidia.com",
		InsecureSkipVerify: true, // #nosec G402 -- test client verifying ephemeral self-signed upstream cert through proxy
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("NVIDIA NAT64 CONNECT TLS handshake failed: %v", err)
	}
	if lastPinned != "[64:ff9b::4b02:7177]:443" {
		t.Fatalf("expected pinned NAT64 IPv6 dial [64:ff9b::4b02:7177]:443, got %q", lastPinned)
	}

	// 2. Mixed public IPv6 + NAT64-IMDS DNS response is rejected fail-closed with 403.
	cConn, cErr := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if cErr != nil {
		t.Fatalf("dial proxy: %v", cErr)
	}
	_, _ = fmt.Fprintf(cConn, "CONNECT mixed-v6.example.test:443 HTTP/1.1\r\nHost: mixed-v6.example.test:443\r\nProxy-Authorization: %s\r\n\r\n", basicAuthHeader(execID, token))
	cResp, crErr := http.ReadResponse(bufio.NewReader(cConn), &http.Request{Method: http.MethodConnect})
	_ = cConn.Close()
	if crErr != nil || cResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on mixed public+NAT64-IMDS DNS, got resp=%v err=%v", cResp, crErr)
	}
	_ = cResp.Body.Close()

	// 3. Literal public IPv6 HTTP forward request preserves bracketed Host header.
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	reqV6, _ := http.NewRequest(http.MethodGet, "http://[2606:4700:4700::1111]/health", nil)
	reqV6.Header.Set("Proxy-Authorization", basicAuthHeader(execID, token))
	respV6, err := client.Do(reqV6)
	if err != nil || respV6.StatusCode != http.StatusOK {
		t.Fatalf("literal IPv6 proxy request failed: resp=%v err=%v", respV6, err)
	}
	_, _ = io.Copy(io.Discard, respV6.Body)
	_ = respV6.Body.Close()
	if observedHostHdr != "[2606:4700:4700::1111]" {
		t.Fatalf("expected bracketed IPv6 Host header [2606:4700:4700::1111], got %q", observedHostHdr)
	}
}
