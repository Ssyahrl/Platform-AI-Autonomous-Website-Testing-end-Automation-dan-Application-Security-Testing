package execution

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

type tarFixtureEntry struct {
	name     string
	body     string
	typ      byte
	linkname string
}

func buildTarGzFixture(t *testing.T, entries []tarFixtureEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: typ,
			Linkname: e.linkname,
		}
		if typ != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%s): %v", e.name, err)
		}
		if typ == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

type zipFixtureEntry struct {
	name  string
	body  string
	mode  os.FileMode
	flags uint16
}

func buildZipFixture(t *testing.T, entries []zipFixtureEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
			Flags:  e.flags,
		}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip CreateHeader(%s): %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write([]byte(e.body)); err != nil {
				t.Fatalf("zip Write(%s): %v", e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip Close: %v", err)
	}
	return buf.Bytes()
}

func defaultSafeExtractCfg() GitHubAcquireConfig {
	return GitHubAcquireConfig{
		MaxExtracted:        4096,
		MaxFiles:            5,
		MaxSingleFile:       512,
		MaxCompressionRatio: 100,
	}
}

type flippingResolver struct {
	calls   atomic.Int32
	records [][]netip.Addr
}

func (r *flippingResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	idx := int(r.calls.Add(1)) - 1
	if idx >= len(r.records) {
		idx = len(r.records) - 1
	}
	return r.records[idx], nil
}

type staticHostResolver struct {
	byHost map[string][]netip.Addr
}

func (r staticHostResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips, ok := r.byHost[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, errors.New("host not found")
}

func TestGitHubHTTPClient_DNSPinningRebindingRedirectAndAuthStrip(t *testing.T) {
	t.Parallel()
	ipPol, err := ssrf.NewIPPolicy(sharedssrf.DefaultLabSubnetCIDR, sharedssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	// 1. Forbidden IPs (loopback, private, link-local) rejected at dial time.
	for _, tc := range []struct {
		name string
		ip   string
	}{
		{"loopback", "127.0.0.1"},
		{"private_10", "10.0.0.15"},
		{"private_192", "192.168.1.25"},
		{"link_local_metadata", "169.254.169.254"},
	} {
		t.Run("block_"+tc.name, func(t *testing.T) {
			dialCalled := false
			res := &flippingResolver{records: [][]netip.Addr{{netip.MustParseAddr(tc.ip)}}}
			cli, err := NewGitHubHTTPClient(GitHubAcquireConfig{
				AllowedHosts: []string{"api.github.com", "codeload.github.com"},
				Resolver:     res,
				DialRawForTest: func(_ context.Context, _, _ string) (net.Conn, error) {
					dialCalled = true
					return nil, errors.New("must not dial forbidden IP")
				},
			}, ipPol, []string{"api.github.com", "codeload.github.com"})
			if err != nil {
				t.Fatalf("NewGitHubHTTPClient: %v", err)
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/repos/org/repo/tarball/HEAD", nil)
			if _, err := cli.Do(req); err == nil {
				t.Fatalf("expected SSRF block for %s (%s)", tc.name, tc.ip)
			}
			if dialCalled {
				t.Fatalf("DialRawForTest must NEVER be called for forbidden IP %s", tc.ip)
			}
		})
	}

	// 2. DNS rebinding: first lookup returns public IP, second lookup flips to 169.254.169.254.
	// DialPinned pins the first validated IP (93.184.216.34) on attempt 1, and blocks attempt 2.
	t.Run("dns_rebinding_pinned_and_blocked", func(t *testing.T) {
		var dialedIPs []string
		res := &flippingResolver{records: [][]netip.Addr{
			{netip.MustParseAddr("93.184.216.34")},
			{netip.MustParseAddr("169.254.169.254")},
		}}
		cli, err := NewGitHubHTTPClient(GitHubAcquireConfig{
			AllowedHosts: []string{"api.github.com"},
			Resolver:     res,
			DialRawForTest: func(_ context.Context, _, pinnedIPPort string) (net.Conn, error) {
				dialedIPs = append(dialedIPs, pinnedIPPort)
				return nil, errors.New("stop after recording pinned dial target")
			},
		}, ipPol, []string{"api.github.com"})
		if err != nil {
			t.Fatalf("NewGitHubHTTPClient: %v", err)
		}
		req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/repos/org/repo/tarball/HEAD", nil)
		_, _ = cli.Do(req1)
		if len(dialedIPs) != 1 || dialedIPs[0] != "93.184.216.34:443" {
			t.Fatalf("expected pinned dial to 93.184.216.34:443, got %v", dialedIPs)
		}
		req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/repos/org/repo/tarball/HEAD", nil)
		if _, err := cli.Do(req2); err == nil {
			t.Fatal("expected rebounded DNS lookup (169.254.169.254) rejected")
		}
		if len(dialedIPs) != 1 {
			t.Fatalf("rebounded IP must never be dialed, got %v", dialedIPs)
		}
	})

	// 3. Redirect validation: disallowed host blocked, redirect DNS rebind blocked,
	// and cross-host redirect to codeload.github.com strips Authorization header.
	t.Run("redirect_policy_and_auth_stripping", func(t *testing.T) {
		res := staticHostResolver{byHost: map[string][]netip.Addr{
			"api.github.com":      {netip.MustParseAddr("140.82.121.6")},
			"codeload.github.com": {netip.MustParseAddr("140.82.121.9")},
		}}
		cli, err := NewGitHubHTTPClient(GitHubAcquireConfig{
			AllowedHosts: []string{"api.github.com", "codeload.github.com"},
			Resolver:     res,
		}, ipPol, []string{"api.github.com", "codeload.github.com"})
		if err != nil {
			t.Fatalf("NewGitHubHTTPClient: %v", err)
		}
		origReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/org/repo/tarball/HEAD", nil)
		origReq.Header.Set("Authorization", "Bearer ghp_secret_must_strip")

		// Disallowed redirect host rejected.
		badNext, _ := http.NewRequest(http.MethodGet, "https://evil.invalid/archive.tar.gz", nil)
		if err := cli.CheckRedirect(badNext, []*http.Request{origReq}); !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected disallowed redirect host blocked, got %v", err)
		}

		// Allowed redirect host strips Authorization.
		goodNext, _ := http.NewRequest(http.MethodGet, "https://codeload.github.com/org/repo/tar.gz/HEAD", nil)
		goodNext.Header.Set("Authorization", "Bearer ghp_secret_must_strip")
		if err := cli.CheckRedirect(goodNext, []*http.Request{origReq}); err != nil {
			t.Fatalf("expected allowed redirect to codeload.github.com accepted, got %v", err)
		}
		if got := goodNext.Header.Get("Authorization"); got != "" {
			t.Fatalf("Authorization header must be stripped on cross-host redirect, got %q", got)
		}

		// Redirect to allowlisted host whose DNS resolves to link-local metadata must be blocked.
		resBad := staticHostResolver{byHost: map[string][]netip.Addr{
			"codeload.github.com": {netip.MustParseAddr("169.254.169.254")},
		}}
		cliBadDNS, _ := NewGitHubHTTPClient(GitHubAcquireConfig{
			AllowedHosts: []string{"api.github.com", "codeload.github.com"},
			Resolver:     resBad,
		}, ipPol, []string{"api.github.com", "codeload.github.com"})
		badDNSNext, _ := http.NewRequest(http.MethodGet, "https://codeload.github.com/org/repo/tar.gz/HEAD", nil)
		if err := cliBadDNS.CheckRedirect(badDNSNext, []*http.Request{origReq}); !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected redirect DNS validation to block 169.254.169.254, got %v", err)
		}
	})

	// 4. Proxy URL with embedded credentials rejected fail-closed.
	t.Run("reject_proxy_credentials", func(t *testing.T) {
		if _, err := NewGitHubHTTPClient(GitHubAcquireConfig{
			ProxyURL: "http://user:pass@proxy.internal:3128", // #nosec G101 -- synthetic proxy URL testing credential rejection
		}, ipPol, []string{"api.github.com"}); !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected proxy credentials rejected, got %v", err)
		}
	})

	// 5. Invalid commit SHA rejected.
	t.Run("invalid_commit_sha", func(t *testing.T) {
		_, err := AcquireGitHubRepository(context.Background(), GitHubAcquireConfig{}, GitHubAcquireRequest{
			RepoURL:   "https://github.com/org/repo",
			CommitSHA: "not-a-sha",
		})
		if !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected invalid commit SHA rejected, got %v", err)
		}
	})

	// 6. Proxy mode: DialContext rejects any non-proxy direct dial (zero direct outbound bypass).
	t.Run("proxy_dial_context_blocks_non_proxy_target", func(t *testing.T) {
		cli, err := NewGitHubHTTPClient(GitHubAcquireConfig{
			ProxyURL: "http://127.0.0.1:3128",
		}, ipPol, []string{"api.github.com", "codeload.github.com"})
		if err != nil {
			t.Fatalf("NewGitHubHTTPClient: %v", err)
		}
		tr, ok := cli.Transport.(*http.Transport)
		if !ok || tr.DialContext == nil {
			t.Fatal("expected *http.Transport with pinned proxy-only DialContext")
		}
		if _, dErr := tr.DialContext(context.Background(), "tcp", "api.github.com:443"); !errors.Is(dErr, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected non-proxy direct dial blocked, got %v", dErr)
		}
	})

	// 7. Proxy failure never falls back to direct outbound and never leaks AuthToken.
	t.Run("proxy_failure_no_direct_fallback_or_token_leak", func(t *testing.T) {
		// Allocate and immediately close a local port so proxy connection refuses immediately.
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("listen: %v", lErr)
		}
		closedProxyAddr := ln.Addr().String()
		_ = ln.Close()

		var targetDialed atomic.Bool
		fakeTok := "ghp_proxy_fail_secret_9876543210"
		_, err := AcquireGitHubRepository(context.Background(), GitHubAcquireConfig{
			ProxyURL: "http://" + closedProxyAddr,
			Resolver: staticHostResolver{byHost: map[string][]netip.Addr{
				"api.github.com": {netip.MustParseAddr("140.82.121.6")},
			}},
			DialRawForTest: func(_ context.Context, _, _ string) (net.Conn, error) {
				targetDialed.Store(true)
				return nil, errors.New("must not fall back to direct dial")
			},
		}, GitHubAcquireRequest{
			RepoURL:   "https://github.com/org/repo",
			CommitSHA: strings.Repeat("a", 40),
			AuthToken: fakeTok,
		})
		if !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected proxy failure denied, got %v", err)
		}
		if targetDialed.Load() {
			t.Fatal("proxy failure MUST NOT fall back to direct outbound")
		}
		if strings.Contains(err.Error(), fakeTok) {
			t.Fatalf("auth token leaked in proxy failure error: %v", err)
		}
	})

	// 8. Proxy refusing CONNECT with 403 fails closed with no direct fallback and no token leak.
	t.Run("proxy_connect_403_fails_closed", func(t *testing.T) {
		var sawConnect atomic.Bool
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				sawConnect.Store(true)
				http.Error(w, "egress policy blocked CONNECT", http.StatusForbidden)
				return
			}
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		}))
		defer proxySrv.Close()

		fakeTok := "ghp_proxy_403_secret_1122334455"
		_, err := AcquireGitHubRepository(context.Background(), GitHubAcquireConfig{
			ProxyURL: proxySrv.URL,
			Resolver: staticHostResolver{byHost: map[string][]netip.Addr{
				"api.github.com": {netip.MustParseAddr("140.82.121.6")},
			}},
		}, GitHubAcquireRequest{
			RepoURL:   "https://github.com/org/repo",
			CommitSHA: strings.Repeat("b", 40),
			AuthToken: fakeTok,
		})
		if !sawConnect.Load() {
			t.Fatal("expected request routed via HTTP CONNECT to configured proxy")
		}
		if !errors.Is(err, ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected CONNECT 403 denied, got %v", err)
		}
		if strings.Contains(err.Error(), fakeTok) {
			t.Fatalf("auth token leaked on CONNECT 403: %v", err)
		}
	})
}

func TestExtractTarGzSafe_AllowsValidAndBlocksAttacks(t *testing.T) {
	t.Parallel()
	cfg := defaultSafeExtractCfg()

	validDir := t.TempDir()
	validArch := buildTarGzFixture(t, []tarFixtureEntry{
		{name: "org-repo-abc123/", typ: tar.TypeDir},
		{name: "org-repo-abc123/README.md", body: "hello"},
		{name: "org-repo-abc123/src/app.py", body: "print(1)"},
	})
	files, nBytes, err := extractTarGzSafe(validArch, validDir, cfg)
	if err != nil {
		t.Fatalf("expected valid tar.gz extracted, got %v", err)
	}
	if files != 2 || nBytes != int64(len("hello")+len("print(1)")) {
		t.Fatalf("unexpected counts files=%d bytes=%d", files, nBytes)
	}
	got, err := os.ReadFile(filepath.Join(validDir, "src", "app.py"))
	if err != nil || string(got) != "print(1)" {
		t.Fatalf("unexpected extracted content got=%q err=%v", string(got), err)
	}

	cases := []struct {
		name    string
		entries []tarFixtureEntry
		cfg     GitHubAcquireConfig
	}{
		{"symlink", []tarFixtureEntry{{name: "org-repo-abc/link", typ: tar.TypeSymlink, linkname: "/etc/passwd"}}, cfg},
		{"hardlink", []tarFixtureEntry{{name: "org-repo-abc/hlink", typ: tar.TypeLink, linkname: "README.md"}}, cfg},
		{"traversal", []tarFixtureEntry{{name: "../../escape.txt", body: "boom"}}, cfg},
		{"absolute_path", []tarFixtureEntry{{name: "/etc/cron.d/evil", body: "boom"}}, cfg},
		{"backslash_traversal", []tarFixtureEntry{{name: `org-repo-abc\..\evil.txt`, body: "boom"}}, cfg},
		{"windows_drive", []tarFixtureEntry{{name: "C:/Windows/win.ini", body: "boom"}}, cfg},
		{
			"duplicate_entry",
			[]tarFixtureEntry{{name: "org-repo-abc/a.txt", body: "1"}, {name: "org-repo-abc/a.txt", body: "2"}},
			cfg,
		},
		{
			"case_collision",
			[]tarFixtureEntry{{name: "org-repo-abc/README.md", body: "1"}, {name: "org-repo-abc/readme.md", body: "2"}},
			cfg,
		},
		{
			"max_files",
			[]tarFixtureEntry{
				{name: "r/1", body: "1"}, {name: "r/2", body: "2"}, {name: "r/3", body: "3"},
				{name: "r/4", body: "4"}, {name: "r/5", body: "5"}, {name: "r/6", body: "6"},
			},
			cfg,
		},
		{
			"max_single_file",
			[]tarFixtureEntry{{name: "r/big.bin", body: string(bytes.Repeat([]byte("A"), 600))}},
			cfg,
		},
		{
			"max_extracted_bytes",
			[]tarFixtureEntry{
				{name: "r/1", body: string(bytes.Repeat([]byte("A"), 400))},
				{name: "r/2", body: string(bytes.Repeat([]byte("B"), 400))},
			},
			GitHubAcquireConfig{MaxExtracted: 700, MaxFiles: 5, MaxSingleFile: 512, MaxCompressionRatio: 100},
		},
		{
			"gzip_bomb_ratio",
			[]tarFixtureEntry{{name: "r/zeros.txt", body: string(bytes.Repeat([]byte("0"), 20000))}},
			GitHubAcquireConfig{MaxExtracted: 50000, MaxFiles: 5, MaxSingleFile: 30000, MaxCompressionRatio: 20},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			arch := buildTarGzFixture(t, tc.entries)
			_, _, err := extractTarGzSafe(arch, dest, tc.cfg)
			if !errors.Is(err, ErrGitHubArchiveUnsafe) {
				t.Fatalf("expected ErrGitHubArchiveUnsafe for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestExtractZipSafe_AllowsValidAndBlocksAttacks(t *testing.T) {
	t.Parallel()
	cfg := defaultSafeExtractCfg()

	validDir := t.TempDir()
	validArch := buildZipFixture(t, []zipFixtureEntry{
		{name: "org-repo-abc/main.go", body: "package main\n"},
	})
	files, nBytes, err := extractZipSafe(validArch, validDir, cfg)
	if err != nil {
		t.Fatalf("expected valid zip extracted, got %v", err)
	}
	if files != 1 || nBytes != int64(len("package main\n")) {
		t.Fatalf("unexpected counts files=%d bytes=%d", files, nBytes)
	}

	cases := []struct {
		name    string
		entries []zipFixtureEntry
		cfg     GitHubAcquireConfig
	}{
		{"encrypted_entry", []zipFixtureEntry{{name: "org-repo-abc/secret.txt", body: "x", flags: zipFlagEncrypted}}, cfg},
		{"symlink", []zipFixtureEntry{{name: "org-repo-abc/sym", body: "/etc/passwd", mode: os.ModeSymlink | 0o777}}, cfg},
		{"zip_slip_traversal", []zipFixtureEntry{{name: "../escape.txt", body: "boom"}}, cfg},
		{"nul_byte", []zipFixtureEntry{{name: "org-repo-abc/a\x00b", body: "boom"}}, cfg},
		{"backslash_traversal", []zipFixtureEntry{{name: `org-repo-abc\..\..\evil`, body: "boom"}}, cfg},
		{
			"duplicate_entry",
			[]zipFixtureEntry{{name: "org-repo-abc/a.txt", body: "1"}, {name: "org-repo-abc/a.txt", body: "2"}},
			cfg,
		},
		{
			"case_collision",
			[]zipFixtureEntry{{name: "org-repo-abc/App.go", body: "1"}, {name: "org-repo-abc/app.go", body: "2"}},
			cfg,
		},
		{
			"max_files",
			[]zipFixtureEntry{
				{name: "r/1", body: "1"}, {name: "r/2", body: "2"}, {name: "r/3", body: "3"},
				{name: "r/4", body: "4"}, {name: "r/5", body: "5"}, {name: "r/6", body: "6"},
			},
			cfg,
		},
		{
			"max_single_file",
			[]zipFixtureEntry{{name: "r/big.bin", body: string(bytes.Repeat([]byte("A"), 600))}},
			cfg,
		},
		{
			"max_extracted_bytes",
			[]zipFixtureEntry{
				{name: "r/1", body: string(bytes.Repeat([]byte("A"), 400))},
				{name: "r/2", body: string(bytes.Repeat([]byte("B"), 400))},
			},
			GitHubAcquireConfig{MaxExtracted: 700, MaxFiles: 5, MaxSingleFile: 512, MaxCompressionRatio: 100},
		},
		{
			"zip_bomb_ratio",
			[]zipFixtureEntry{{name: "r/bomb.txt", body: string(bytes.Repeat([]byte("0"), 20000))}},
			GitHubAcquireConfig{MaxExtracted: 50000, MaxFiles: 5, MaxSingleFile: 30000, MaxCompressionRatio: 20},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			arch := buildZipFixture(t, tc.entries)
			_, _, err := extractZipSafe(arch, dest, tc.cfg)
			if !errors.Is(err, ErrGitHubArchiveUnsafe) {
				t.Fatalf("expected ErrGitHubArchiveUnsafe for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestLockDirReadOnly_PropagatesChmodError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(f, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// Also directly verify safeArchiveRelPath rejects NUL bytes and control characters
	// (Go's archive/tar.Writer itself refuses to encode NUL in PAX headers).
	if _, ok := safeArchiveRelPath("org-repo-abc/bad\x00.txt"); ok {
		t.Fatal("expected safeArchiveRelPath to reject NUL byte")
	}
	if _, ok := safeArchiveRelPath("org-repo-abc/ctrl\x07.txt"); ok {
		t.Fatal("expected safeArchiveRelPath to reject control char")
	}

	err := lockDirReadOnly(dir, func(_ string, _ os.FileMode) error {
		return os.ErrPermission
	})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected os.ErrPermission propagated, got %v", err)
	}

	// Ensure oversized archive streaming check runs against real HTTP response.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("Z"), 2048))
	}))
	defer srv.Close()
	su, _ := url.Parse(srv.URL)
	_, acqErr := AcquireGitHubRepository(context.Background(), GitHubAcquireConfig{
		AllowedHosts:    []string{su.Host},
		AllowHTTPForLab: true,
		AllowPrivateLab: true,
		MaxArchiveBytes: 512,
		Resolver:        &flippingResolver{records: [][]netip.Addr{{netip.MustParseAddr(su.Hostname())}}},
	}, GitHubAcquireRequest{RepoURL: srv.URL + "/org/repo", CommitSHA: strings.Repeat("a", 40)})
	if !errors.Is(acqErr, ErrGitHubAcquisitionDenied) {
		t.Fatalf("expected oversized/loopback mock rejected, got %v", acqErr)
	}
}
