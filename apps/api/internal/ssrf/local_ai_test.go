package ssrf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
)

type staticAIResolver map[string][]netip.Addr

func (r staticAIResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	return addrs, nil
}

func TestCloudAIURLAndClientPolicy(t *testing.T) {
	basePol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	if _, err := ValidateCloudAIURL("https://api.openai.com/v1", basePol); err != nil {
		t.Fatalf("expected https://api.openai.com/v1 valid, got: %v", err)
	}
	if _, err := ValidateCloudAIURL("https://integrate.api.nvidia.com/v1", basePol); err != nil {
		t.Fatalf("expected https://integrate.api.nvidia.com/v1 valid, got: %v", err)
	}

	rejected := []string{
		"http://api.openai.com/v1",
		"https://127.0.0.1:11434/v1",
		"https://localhost:11434/v1",
		"https://169.254.169.254/latest/meta-data",
		"https://192.168.1.20/v1",
		"https://api.openai.com:11434/v1",
	}
	for _, raw := range rejected {
		if _, err := ValidateCloudAIURL(raw, basePol); err == nil {
			t.Fatalf("expected Cloud AI URL %q to be rejected", raw)
		}
	}
}

func TestLocalAIPolicyAndClientEnforcement(t *testing.T) {
	basePol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	// Disallow dangerous endpoints even if configured in rawEndpoints.
	badConfigs := [][]string{
		{"169.254.169.254:11434"},
		{"127.0.0.1:5432"},
		{"127.0.0.1:5433"},
		{"127.0.0.1:2375"},
		{"127.0.0.1:8090"},
		{"172.28.0.5:11434"},
		{"172.29.0.5:11434"},
		{"0.0.0.0:11434"},
	}
	for _, entries := range badConfigs {
		if _, err := NewLocalAIPolicy(basePol, entries); err == nil {
			t.Fatalf("expected NewLocalAIPolicy to reject %v", entries)
		}
	}

	pol, err := NewLocalAIPolicy(basePol, append(append([]string{}, DefaultLocalAIAllowedEndpoints...), "ollama-tunnel.internal:11434"))
	if err != nil {
		t.Fatalf("NewLocalAIPolicy valid: %v", err)
	}

	// Authorized endpoints succeed.
	for _, okURL := range []string{
		"http://127.0.0.1:11434/api/tags",
		"http://localhost:11434/api/chat",
		"http://127.0.0.1:1234/v1/models",
		"http://127.0.0.1:8000/v1/chat/completions",
	} {
		if _, err := ValidateLocalAIURL(okURL, pol); err != nil {
			t.Fatalf("expected %q allowed, got: %v", okURL, err)
		}
	}

	// Unauthorized ports/hosts/schemes/metadata fail.
	for _, badURL := range []string{
		"http://127.0.0.1:9999/api/tags",
		"http://192.168.1.50:11434/api/tags",
		"http://169.254.169.254:80/latest/meta-data",
		"http://127.0.0.1:5433/",
		"file:///etc/passwd",
		"http://0177.0.0.1:11434/api/tags",
	} {
		if _, err := ValidateLocalAIURL(badURL, pol); err == nil {
			t.Fatalf("expected %q to be rejected by LocalAIPolicy", badURL)
		}
	}

	// DNS rebinding checks:
	// 1. Non-localhost hostname resolving to loopback or metadata MUST be blocked.
	rebindLoopback := staticAIResolver{
		"ollama-tunnel.internal": {netip.MustParseAddr("127.0.0.1")},
	}
	if _, err := ResolveAndValidateLocalAIHost(context.Background(), rebindLoopback, pol, "ollama-tunnel.internal", 11434); err == nil {
		t.Fatal("expected non-localhost DNS rebinding to 127.0.0.1 to be blocked")
	}

	rebindMetadata := staticAIResolver{
		"ollama-tunnel.internal": {netip.MustParseAddr("169.254.169.254")},
	}
	if _, err := ResolveAndValidateLocalAIHost(context.Background(), rebindMetadata, pol, "ollama-tunnel.internal", 11434); err == nil {
		t.Fatal("expected DNS rebinding to metadata IP 169.254.169.254 to be blocked")
	}

	// 2.Dedicated tunnel IP (e.g. WireGuard 10.200.0.2) succeeds when hostname:port is allowlisted.
	validTunnel := staticAIResolver{
		"ollama-tunnel.internal": {netip.MustParseAddr("10.200.0.2")},
	}
	addrs, err := ResolveAndValidateLocalAIHost(context.Background(), validTunnel, pol, "ollama-tunnel.internal", 11434)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "10.200.0.2" {
		t.Fatalf("expected valid tunnel resolution 10.200.0.2, got addrs=%v err=%v", addrs, err)
	}

	// 3. Cross-endpoint redirect MUST be blocked by LocalAIHTTPClient.
	var srv1URL, srv2URL string
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()
	srv2URL = srv2.URL

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cross" {
			http.Redirect(w, r, srv2URL+"/pwned", http.StatusFound)
			return
		}
		if r.URL.Path == "/same" {
			http.Redirect(w, r, srv1URL+"/ok", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv1.Close()
	srv1URL = srv1.URL

	u1, _ := url.Parse(srv1.URL)
	u2, _ := url.Parse(srv2.URL)
	p1, _ := strconv.Atoi(u1.Port())
	p2, _ := strconv.Atoi(u2.Port())
	_ = p1
	_ = p2

	livePol, err := NewLocalAIPolicy(basePol, []string{u1.Host, u2.Host})
	if err != nil {
		t.Fatalf("NewLocalAIPolicy live: %v", err)
	}
	client, err := NewLocalAIHTTPClient(LocalAIClientConfig{Policy: livePol})
	if err != nil {
		t.Fatalf("NewLocalAIHTTPClient: %v", err)
	}

	// Same-origin redirect works.
	reqSame, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv1.URL+"/same", nil)
	respSame, err := client.Do(reqSame)
	if err != nil {
		t.Fatalf("expected same-origin redirect allowed, got: %v", err)
	}
	_ = respSame.Body.Close()

	// Cross-origin redirect fails even when srv2 is also in AllowedEndpoints!
	reqCross, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv1.URL+"/cross", nil)
	respCross, err := client.Do(reqCross)
	if respCross != nil && respCross.Body != nil {
		_ = respCross.Body.Close()
	}
	if err == nil {
		t.Fatal("expected cross-endpoint redirect to be blocked")
	}
}
