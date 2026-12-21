package egressproxy_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	alpinePinnedRef     = "docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	egressProxyImageTag = "sentriq/egress-proxy:0.1.0"
)

type contactEventPayload struct {
	ExecutionID string `json:"execution_id"`
	DestHost    string `json:"dest_host"`
	DestIP      string `json:"dest_ip"`
	DestPort    uint16 `json:"dest_port"`
	Protocol    string `json:"protocol"`
}

func runDockerCmd(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // static docker CLI invocation in integration test
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func cleanupContainer(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = runDockerCmd(ctx, "rm", "-f", name)
}

func requireLiveDockerSetup(t *testing.T) {
	t.Helper()
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if out, err := runDockerCmd(ctx, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker daemon unavailable (%v): %s", err, out)
	}
	for _, netName := range []string{"sentriq-worker-internal", "sentriq-lab-targets", "sentriq-egress-external"} {
		if out, err := runDockerCmd(ctx, "network", "inspect", netName, "--format", "{{.Internal}}"); err != nil {
			t.Fatalf("required docker network %s missing (%v): %s", netName, err, out)
		}
	}
	if out, err := runDockerCmd(ctx, "image", "inspect", egressProxyImageTag, "--format", "{{.Config.User}}"); err != nil {
		t.Fatalf("required image %s missing (%v): %s", egressProxyImageTag, err, out)
	} else if out != "10001:10001" {
		t.Fatalf("%s Config.User = %q, want 10001:10001", egressProxyImageTag, out)
	}
}

func buildDummyLabBinary(t *testing.T, dir string) string {
	t.Helper()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "dummy-lab")
	src := `package main

import (
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
)

func main() {
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "lab-ok")
	})
	mux.HandleFunc("/redir-meta", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/admin/users", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "admin-secret")
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "hits=%d\n", hits.Load())
	})
	log.Fatal(http.ListenAndServe("0.0.0.0:3000", mux))
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write dummy lab source: %v", err)
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", binPath, srcPath) //nolint:gosec // test helper compilation
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build dummy lab binary: %v\n%s", err, string(out))
	}
	if err := os.Chmod(binPath, 0o755); err != nil { //nolint:gosec // executable mounted into container
		t.Fatalf("chmod dummy lab binary: %v", err)
	}
	return binPath
}

func unixAdminClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func registerLeaseViaUnixSocket(t *testing.T, sockPath, adminToken string, payload map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal lease payload: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://unix/v1/leases", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := unixAdminClient(sockPath).Do(req)
	if err != nil {
		t.Fatalf("register lease over unix socket: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("lease register status = %d, body=%s", resp.StatusCode, string(body))
	}
}

func TestEgressProxyDockerE2EIsolationAndCallbacks(t *testing.T) {
	requireLiveDockerSetup(t)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1. Verify startup fails closed if any DB/master-key env var is supplied.
	if out, err := runDockerCmd(ctx,
		"run", "--rm", "--network", "none",
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"-e", "SENTRIQ_DB_DSN=postgres://bad:bad@172.28.0.1:5433/sentriq",
		"-e", "SENTRIQ_EGRESS_ADMIN_TOKEN=adm",
		"-e", "SENTRIQ_EGRESS_HMAC_SECRET=sec",
		egressProxyImageTag,
	); err == nil {
		t.Fatalf("expected startup failure when SENTRIQ_DB_DSN set, got success: %s", out)
	} else if !strings.Contains(out, "SENTRIQ_DB_DSN") {
		t.Fatalf("unexpected error output for SENTRIQ_DB_DSN rejection: %s", out)
	}

	tmpDir := t.TempDir()
	labBin := buildDummyLabBinary(t, tmpDir)
	sockDir := filepath.Join(tmpDir, "sock")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatalf("mkdir sockDir: %v", err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	labName := "sentriq-e2e-lab-" + suffix
	proxyName := "sentriq-e2e-proxy-" + suffix
	t.Cleanup(func() {
		cleanupContainer(proxyName)
		cleanupContainer(labName)
	})

	// 2. Start dummy private-lab server strictly inside sentriq-lab-targets.
	const labIP = "172.29.0.55"
	if out, err := runDockerCmd(ctx,
		"run", "-d", "--name", labName,
		"--network", "sentriq-lab-targets", "--ip", labIP,
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"--user", "10001:10001",
		"-v", labBin+":/usr/local/bin/dummy-lab:ro",
		alpinePinnedRef, "/usr/local/bin/dummy-lab",
	); err != nil {
		t.Fatalf("start dummy lab container: %v\n%s", err, out)
	}

	// Wait until dummy-lab is accepting connections via docker exec nc inside lab container.
	for i := 0; i < 30; i++ {
		if _, err := runDockerCmd(ctx, "exec", labName, "nc", "-z", "127.0.0.1", "3000"); err == nil {
			break
		}
		if i == 29 {
			logs, _ := runDockerCmd(ctx, "logs", labName)
			t.Fatalf("dummy-lab failed to listen on :3000:\n%s", logs)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 3. Start host contact.sock receiver verifying HMAC-SHA256 signature.
	const adminToken = "adm-e2e-secret-token" //nolint:gosec // ephemeral test fixture token
	const hmacSecret = "hmac-e2e-secret-key"  //nolint:gosec // ephemeral test fixture secret
	contactSockHost := filepath.Join(sockDir, "contact.sock")
	adminSockHost := filepath.Join(sockDir, "admin.sock")

	var mu sync.Mutex
	var callbacks []contactEventPayload
	contactMux := http.NewServeMux()
	contactMux.HandleFunc("/v1/internal/proxy/target-contacted", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		mac.Write(body)
		wantSig := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(r.Header.Get("X-Sentriq-Proxy-Signature")), []byte(wantSig)) {
			http.Error(w, "invalid hmac signature", http.StatusUnauthorized)
			return
		}
		var evt contactEventPayload
		if err := json.Unmarshal(body, &evt); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		callbacks = append(callbacks, evt)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	contactLis, err := net.Listen("unix", contactSockHost)
	if err != nil {
		t.Fatalf("listen contact.sock: %v", err)
	}
	contactSrv := &http.Server{Handler: contactMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = contactSrv.Serve(contactLis) }()
	defer func() { _ = contactSrv.Close() }()

	// 4. Start hardened sentriq/egress-proxy:0.1.0 container bridging worker-internal <-> lab-targets/egress-external.
	const proxyIP = "172.28.0.250"
	userFlag := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if out, err := runDockerCmd(ctx,
		"create", "--name", proxyName,
		"--network", "sentriq-worker-internal", "--ip", proxyIP,
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"--user", userFlag,
		"-v", sockDir+":/run/sentriq/proxy",
		"-e", "SENTRIQ_EGRESS_LISTEN_ADDR="+proxyIP+":3128",
		"-e", "SENTRIQ_EGRESS_ADMIN_SOCKET=/run/sentriq/proxy/admin.sock",
		"-e", "SENTRIQ_EGRESS_CONTACT_SOCKET=/run/sentriq/proxy/contact.sock",
		"-e", "SENTRIQ_EGRESS_ADMIN_TOKEN="+adminToken,
		"-e", "SENTRIQ_EGRESS_HMAC_SECRET="+hmacSecret,
		"-e", "SENTRIQ_LAB_SUBNET_CIDR=172.29.0.0/24",
		"-e", "SENTRIQ_WORKER_SUBNET_CIDR=172.28.0.0/24",
		"-e", "SENTRIQ_EGRESS_EXTERNAL_SUBNET_CIDR=172.30.0.0/24",
		egressProxyImageTag,
	); err != nil {
		t.Fatalf("create proxy container: %v\n%s", err, out)
	}
	if out, err := runDockerCmd(ctx, "network", "connect", "sentriq-lab-targets", proxyName); err != nil {
		t.Fatalf("connect proxy to lab-targets: %v\n%s", err, out)
	}
	if out, err := runDockerCmd(ctx, "network", "connect", "sentriq-egress-external", proxyName); err != nil {
		t.Fatalf("connect proxy to egress-external: %v\n%s", err, out)
	}
	if out, err := runDockerCmd(ctx, "start", proxyName); err != nil {
		t.Fatalf("start proxy container: %v\n%s", err, out)
	}
	wantImgID, err := runDockerCmd(ctx, "image", "inspect", egressProxyImageTag, "--format", "{{.Id}}")
	if err != nil {
		t.Fatalf("inspect rebuilt image id: %v", err)
	}
	if runtimeIdentity, err := runDockerCmd(ctx, "inspect", proxyName, "--format", "{{.Image}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}"); err != nil {
		t.Fatalf("inspect running proxy container: %v", err)
	} else {
		if !strings.HasPrefix(runtimeIdentity, wantImgID+"|"+userFlag+"|true|[ALL]|") || !strings.Contains(runtimeIdentity, "no-new-privileges:true") {
			t.Fatalf("unexpected runtime proxy identity/security settings: %s (want image %s user %s)", runtimeIdentity, wantImgID, userFlag)
		}
		t.Logf("verified running proxy container identity: %s", runtimeIdentity)
	}
	if resolvOut, err := runDockerCmd(ctx, "exec", proxyName, "cat", "/etc/resolv.conf"); err != nil {
		t.Fatalf("read proxy resolv.conf: %v", err)
	} else if strings.Contains(resolvOut, "ExtServers: [127.0.0.1]") {
		t.Fatalf("proxy container should resolve external DNS via sentriq-egress-external, got:\n%s", resolvOut)
	}

	// Wait for admin.sock and verify 0600 mode.
	for i := 0; i < 40; i++ {
		if info, statErr := os.Stat(adminSockHost); statErr == nil {
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("admin.sock permission = %o, want 0600", perm)
			}
			break
		}
		if i == 39 {
			logs, _ := runDockerCmd(ctx, "logs", proxyName)
			t.Fatalf("admin.sock did not appear:\n%s", logs)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 5. Register Lease #1 via admin.sock.
	const exec1ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
	const workerToken = "worker-e2e-proxy-token-secret" //nolint:gosec // ephemeral test fixture token
	exec1Cred := exec1ID + ":" + workerToken
	registerLeaseViaUnixSocket(t, adminSockHost, adminToken, map[string]any{
		"execution_id":         exec1ID,
		"token":                workerToken,
		"is_private_lab":       true,
		"ttl_seconds":          120,
		"allowed_hosts":        []string{"dummy-shop.lab:3000"},
		"allowed_methods":      []string{"GET", "POST"},
		"include_paths":        []string{"/ok", "/redir-meta"},
		"exclude_paths":        []string{"/admin"},
		"max_requests_per_sec": 20,
		"private_lab_endpoints": []map[string]any{
			{"host": "dummy-shop.lab", "ip": labIP, "port": 3000},
		},
	})

	// Helper to run an ephemeral hardened worker inside sentriq-worker-internal.
	runWorkerShell := func(script string) (string, error) {
		return runDockerCmd(ctx,
			"run", "--rm",
			"--network", "sentriq-worker-internal",
			"--dns", "127.0.0.1", "--dns-search", ".", "--dns-opt", "ndots:0",
			"--add-host", "sentriq-egress-proxy:"+proxyIP,
			"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
			"--user", "10001:10001",
			"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
			alpinePinnedRef, "/bin/sh", "-eu", "-c", script,
		)
	}

	// 6. Prove worker isolation + blocked egress paths + denied proxy requests BEFORE valid target contact.
	isolationScript := fmt.Sprintf(`
grep -q '^# ExtServers: \[127\.0\.0\.1\]$' /etc/resolv.conf
test ! -S /var/run/docker.sock
if nslookup example.com >/dev/null 2>&1; then echo "external dns leaked"; exit 21; fi
if nc -z -w 1 1.1.1.1 80 >/dev/null 2>&1; then echo "direct internet leaked"; exit 22; fi
if nc -z -w 1 169.254.169.254 80 >/dev/null 2>&1; then echo "direct metadata leaked"; exit 23; fi
if nc -z -w 1 %s 3000 >/dev/null 2>&1; then echo "direct lab ip leaked"; exit 24; fi
if nc -z -w 1 172.28.0.1 5433 >/dev/null 2>&1; then echo "host postgres gateway leaked"; exit 25; fi
if nc -z -w 1 172.28.0.1 11434 >/dev/null 2>&1; then echo "host ollama gateway leaked"; exit 26; fi

r1=$(printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r1" | grep -q "407 Proxy Authentication Required"

r2=$(printf "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r2" | grep -q "403 Forbidden"

r3=$(printf "GET http://dummy-shop.lab:3001/ok HTTP/1.1\r\nHost: dummy-shop.lab:3001\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r3" | grep -q "403 Forbidden"

r4=$(printf "GET http://dummy-shop.lab:3000/admin/users HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r4" | grep -q "403 Forbidden"

r5=$(printf "DELETE http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r5" | grep -q "403 Forbidden"

r6=$(printf "GET http://[::1]/ HTTP/1.1\r\nHost: [::1]\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r6" | grep -q "403 Forbidden"

r7=$(printf "GET http://[fd00:ec2::254]/latest/meta-data/ HTTP/1.1\r\nHost: [fd00:ec2::254]\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r7" | grep -q "403 Forbidden"

r8=$(printf "GET http://[64:ff9b::169.254.169.254]/latest/meta-data/ HTTP/1.1\r\nHost: [64:ff9b::169.254.169.254]\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n" | nc -w 3 sentriq-egress-proxy 3128 || true)
echo "$r8" | grep -q "403 Forbidden"
echo "PRE_CONTACT_CHECKS_OK"
`, labIP, exec1Cred, exec1Cred, exec1Cred, exec1Cred, exec1Cred, exec1Cred, exec1Cred)

	if out, err := runWorkerShell(isolationScript); err != nil {
		logs, _ := runDockerCmd(ctx, "logs", proxyName)
		t.Fatalf("isolation/negative proxy checks failed: %v\nWORKER:\n%s\nPROXY:\n%s", err, out, logs)
	} else if !strings.Contains(out, "PRE_CONTACT_CHECKS_OK") {
		t.Fatalf("unexpected worker output: %s", out)
	}

	mu.Lock()
	if len(callbacks) != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 contact callbacks before allowed target dial, got %d", len(callbacks))
	}
	mu.Unlock()

	// 7. Execute valid request & redirect-to-metadata through proxy from hardened worker.
	allowAndRedirectScript := fmt.Sprintf(`
ok_resp=$( { printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n"; sleep 1; } | nc -w 3 sentriq-egress-proxy 3128 || true )
echo "ok_resp=$ok_resp"
echo "$ok_resp" | grep -q "200 OK"
echo "$ok_resp" | grep -q "lab-ok"

redir_resp=$( { printf "GET http://dummy-shop.lab:3000/redir-meta HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n"; sleep 1; } | nc -w 3 sentriq-egress-proxy 3128 || true )
echo "$redir_resp" | grep -q "403 Forbidden"
echo "ALLOW_AND_REDIRECT_CHECKS_OK"
`, exec1Cred, exec1Cred)

	if out, err := runWorkerShell(allowAndRedirectScript); err != nil {
		logs, _ := runDockerCmd(ctx, "logs", proxyName)
		labLogs, _ := runDockerCmd(ctx, "logs", labName)
		labState, _ := runDockerCmd(ctx, "inspect", labName, "--format", "{{json .State}}")
		proxyProbe, _ := runDockerCmd(ctx, "exec", proxyName, "sh", "-c", "ip addr; ip route; nc -z -v -w 2 172.29.0.55 3000 2>&1 || true")
		t.Fatalf("allowed/redirect proxy checks failed: %v\nWORKER:\n%s\nPROXY:\n%s\nLAB:\n%s\nLAB_STATE=%s\nPROXY_PROBE=%s", err, out, logs, labLogs, labState, proxyProbe)
	} else if !strings.Contains(out, "ALLOW_AND_REDIRECT_CHECKS_OK") {
		t.Fatalf("unexpected worker output: %s", out)
	}

	mu.Lock()
	if len(callbacks) != 1 {
		mu.Unlock()
		t.Fatalf("expected exactly 1 singleflight contact callback, got %d (%+v)", len(callbacks), callbacks)
	}
	cb := callbacks[0]
	mu.Unlock()
	if cb.ExecutionID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1" || cb.DestHost != "dummy-shop.lab" || cb.DestIP != labIP || cb.DestPort != 3000 || cb.Protocol != "http" {
		t.Fatalf("unexpected contact callback payload: %+v", cb)
	}

	// 8a. Live public DNS resolution over sentriq-egress-external + DNS failure fail-closed + private lab IP-only rejection.
	const exec3ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3"
	const workerToken3 = "worker-e2e-public-dns-token" //nolint:gosec // ephemeral test fixture token
	exec3Cred := exec3ID + ":" + workerToken3
	registerLeaseViaUnixSocket(t, adminSockHost, adminToken, map[string]any{
		"execution_id":         exec3ID,
		"token":                workerToken3,
		"is_private_lab":       false,
		"ttl_seconds":          120,
		"allowed_hosts":        []string{"example.com", "integrate.api.nvidia.com", "nonexistent.sentriq-test.invalid"},
		"allowed_methods":      []string{"GET"},
		"include_paths":        []string{"/*"},
		"max_requests_per_sec": 20,
	})

	publicDNSScript := fmt.Sprintf(`
if nslookup example.com >/dev/null 2>&1; then echo "worker dns must stay blocked"; exit 31; fi
if nc -z -w 1 104.20.23.154 80 >/dev/null 2>&1; then echo "worker direct public egress must stay blocked"; exit 32; fi

pub_resp=$( { printf "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n"; sleep 2; } | nc -w 5 sentriq-egress-proxy 3128 || true )
echo "pub_resp_head=$(echo "$pub_resp" | head -n 5)"
echo "$pub_resp" | grep -q "200 OK"
echo "$pub_resp" | grep -q "Example Domain"

nv_connect=$( { printf "CONNECT integrate.api.nvidia.com:443 HTTP/1.1\r\nHost: integrate.api.nvidia.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n"; sleep 1; } | nc -w 5 sentriq-egress-proxy 3128 || true )
echo "nv_connect_head=$(echo "$nv_connect" | head -n 1)"
echo "$nv_connect" | grep -q "200 Connection Established"

dns_fail_resp=$( { printf "GET http://nonexistent.sentriq-test.invalid/ HTTP/1.1\r\nHost: nonexistent.sentriq-test.invalid\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n"; sleep 1; } | nc -w 4 sentriq-egress-proxy 3128 || true )
echo "dns_fail_resp=$dns_fail_resp"
echo "$dns_fail_resp" | grep -q "502 Bad Gateway"
echo "PUBLIC_DNS_AND_FAIL_CLOSED_OK"
`, exec3Cred, exec3Cred, exec3Cred)

	if out, err := runWorkerShell(publicDNSScript); err != nil {
		logs, _ := runDockerCmd(ctx, "logs", proxyName)
		t.Fatalf("live public DNS check failed: %v\nWORKER:\n%s\nPROXY:\n%s", err, out, logs)
	} else if !strings.Contains(out, "PUBLIC_DNS_AND_FAIL_CLOSED_OK") {
		t.Fatalf("unexpected public DNS output: %s", out)
	}

	mu.Lock()
	if len(callbacks) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 contact callbacks (lab + example.com), got %d (%+v)", len(callbacks), callbacks)
	}
	pubCB := callbacks[1]
	mu.Unlock()
	parsedPubIP, parseErr := netip.ParseAddr(pubCB.DestIP)
	if pubCB.ExecutionID != exec3ID || pubCB.DestHost != "example.com" || pubCB.DestPort != 80 || pubCB.Protocol != "http" ||
		parseErr != nil || !parsedPubIP.IsValid() || parsedPubIP.IsPrivate() || parsedPubIP.IsLoopback() || parsedPubIP.IsLinkLocalUnicast() {
		t.Fatalf("unexpected public contact callback payload: %+v", pubCB)
	}

	// Exact private lab host binding: lease store rejects IP-literal allowed_hosts at registration (400),
	// and valid Lease #1 rejects IP-only HTTP request (403).
	badLabLeaseRaw, _ := json.Marshal(map[string]any{ //nolint:gosec // ephemeral test fixture token
		"execution_id":         "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4",
		"token":                "worker-e2e-exact-lab-token",
		"is_private_lab":       true,
		"ttl_seconds":          120,
		"allowed_hosts":        []string{"dummy-shop.lab:3000", labIP + ":3000"},
		"allowed_methods":      []string{"GET"},
		"include_paths":        []string{"/ok"},
		"max_requests_per_sec": 20,
		"private_lab_endpoints": []map[string]any{
			{"host": "dummy-shop.lab", "ip": labIP, "port": 3000},
		},
	})
	badReq, _ := http.NewRequest(http.MethodPost, "http://unix/v1/leases", bytes.NewReader(badLabLeaseRaw))
	badReq.Header.Set("Authorization", "Bearer "+adminToken)
	badReq.Header.Set("Content-Type", "application/json")
	badResp, badErr := unixAdminClient(adminSockHost).Do(badReq)
	if badErr != nil {
		t.Fatalf("post bad lab lease: %v", badErr)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting IP-literal in private lab allowed_hosts, got %d", badResp.StatusCode)
	}

	ipLiteralLabScript := fmt.Sprintf(`
r=$( { printf "GET http://%s:3000/ok HTTP/1.1\r\nHost: %s:3000\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n"; sleep 1; } | nc -w 3 sentriq-egress-proxy 3128 || true )
echo "$r" | grep -q "403 Forbidden"
echo "EXACT_LAB_IP_LITERAL_BLOCKED_OK"
`, labIP, labIP, exec1Cred)
	if out, err := runWorkerShell(ipLiteralLabScript); err != nil || !strings.Contains(out, "EXACT_LAB_IP_LITERAL_BLOCKED_OK") {
		logs, _ := runDockerCmd(ctx, "logs", proxyName)
		t.Fatalf("private lab IP-literal bypass check failed: %v\nWORKER:\n%s\nPROXY:\n%s", err, out, logs)
	}

	// 8b. Check proxy logs confirm public DNS resolution, DNS_LOOKUP_FAILED fail-closed, and NO leaked secrets.
	proxyLogs, err := runDockerCmd(ctx, "logs", proxyName)
	if err != nil {
		t.Fatalf("read proxy logs: %v", err)
	}
	if !strings.Contains(proxyLogs, `"dest_host":"example.com"`) || !strings.Contains(proxyLogs, `"decision":"ALLOW"`) {
		t.Fatalf("expected ALLOW audit log for example.com in proxy logs:\n%s", proxyLogs)
	}
	if !strings.Contains(proxyLogs, `"reason_code":"DNS_LOOKUP_FAILED"`) || !strings.Contains(proxyLogs, `"target_contacted":false`) {
		t.Fatalf("expected DNS_LOOKUP_FAILED fail-closed audit log in proxy logs:\n%s", proxyLogs)
	}
	if strings.Contains(proxyLogs, workerToken) || strings.Contains(proxyLogs, workerToken3) ||
		strings.Contains(proxyLogs, adminToken) || strings.Contains(proxyLogs, hmacSecret) {
		t.Fatalf("secret leaked in egress proxy logs:\n%s", proxyLogs)
	}

	// 9. Fail-closed callback test: stop contactSrv, register Lease #2, request /ok -> proxy returns 502 and target is not hit a 3rd time.
	statsBefore, err := runDockerCmd(ctx, "exec", labName, "sh", "-c", `printf "GET /stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" | nc -w 2 127.0.0.1 3000`)
	if err != nil || !strings.Contains(statsBefore, "hits=2") {
		t.Fatalf("expected hits=2 before callback failure check, got %q (err=%v)", statsBefore, err)
	}

	_ = contactSrv.Close()
	_ = os.Remove(contactSockHost)

	const exec2ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2"
	const workerToken2 = "worker-e2e-proxy-token-two" //nolint:gosec // ephemeral test fixture token
	exec2Cred := exec2ID + ":" + workerToken2
	registerLeaseViaUnixSocket(t, adminSockHost, adminToken, map[string]any{
		"execution_id":         exec2ID,
		"token":                workerToken2,
		"is_private_lab":       true,
		"ttl_seconds":          120,
		"allowed_hosts":        []string{"dummy-shop.lab:3000"},
		"allowed_methods":      []string{"GET"},
		"include_paths":        []string{"/ok"},
		"max_requests_per_sec": 20,
		"private_lab_endpoints": []map[string]any{
			{"host": "dummy-shop.lab", "ip": labIP, "port": 3000},
		},
	})

	failClosedScript := fmt.Sprintf(`
r=$( { printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n"; sleep 1; } | nc -w 3 sentriq-egress-proxy 3128 || true )
echo "fail_closed=$r"
echo "$r" | grep -q "503 Service Unavailable"
echo "CALLBACK_FAIL_CLOSED_OK"
`, exec2Cred)

	if out, err := runWorkerShell(failClosedScript); err != nil {
		logs, _ := runDockerCmd(ctx, "logs", proxyName)
		t.Fatalf("callback fail-closed check failed: %v\nWORKER:\n%s\nPROXY:\n%s", err, out, logs)
	} else if !strings.Contains(out, "CALLBACK_FAIL_CLOSED_OK") {
		t.Fatalf("unexpected fail-closed worker output: %s", out)
	}

	statsAfter, err := runDockerCmd(ctx, "exec", labName, "sh", "-c", `printf "GET /stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" | nc -w 2 127.0.0.1 3000`)
	if err != nil || !strings.Contains(statsAfter, "hits=2") {
		t.Fatalf("expected dummy lab hits to stay 2 when contact callback fails fail-closed, got %q (err=%v)", statsAfter, err)
	}
}
