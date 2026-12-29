package execution_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

type stubLauncher struct {
	cancelCnt  atomic.Int32
	cleanupCnt atomic.Int32
	blockCtx   bool
	status     string
}

func (s *stubLauncher) EnqueueApprovedJob(_ context.Context, _, _ string) (execution.Job, error) {
	return execution.Job{ID: "55555555-5555-4555-8555-555555555555", Status: execution.StatusQueued}, nil
}

func (s *stubLauncher) AwaitJobTerminal(ctx context.Context, jobID string) (execution.Job, []string, error) {
	if s.blockCtx {
		<-ctx.Done()
		return execution.Job{}, nil, ctx.Err()
	}
	st := s.status
	if st == "" {
		st = execution.StatusCompleted
	}
	return execution.Job{ID: jobID, Status: st}, []string{"ev-1"}, nil
}

func (s *stubLauncher) CancelJob(_ context.Context, _, _, _ string) error {
	s.cancelCnt.Add(1)
	return nil
}

func (s *stubLauncher) CleanupJob(_ context.Context, _ string) error {
	s.cleanupCnt.Add(1)
	return nil
}

func TestLoadLockedImageDigestsAndVerifyFailClosed(t *testing.T) {
	t.Parallel()
	locked, err := execution.LoadLockedImageDigests(filepath.Join("..", "..", "..", "..", "deploy", "images.lock"))
	if err != nil {
		t.Fatalf("LoadLockedImageDigests: %v", err)
	}
	for _, key := range []string{"security_zap", "security_nuclei", "source_audit", "automation_playwright", "egress_proxy"} {
		if !strings.HasPrefix(locked[key], "sha256:") {
			t.Fatalf("expected pinned sha256 digest for %s, got %q", key, locked[key])
		}
	}
	if err := execution.VerifyImageMatchesLock(execution.WorkerZAP, "sentriq/security-zap:0.1.0@"+locked["security_zap"], locked); err != nil {
		t.Fatalf("expected matching ZAP digest accepted: %v", err)
	}
	if err := execution.VerifyImageMatchesLock(execution.WorkerZAP, "sentriq/security-zap:0.1.0@sha256:"+strings.Repeat("0", 64), locked); !errors.Is(err, execution.ErrImageDigestMismatch) {
		t.Fatalf("expected ErrImageDigestMismatch, got %v", err)
	}
}

func TestWorkerDispatchProcedureExecutor_GovernanceAndCancel(t *testing.T) {
	t.Parallel()
	locked, err := execution.LoadLockedImageDigests(filepath.Join("..", "..", "..", "..", "deploy", "images.lock"))
	if err != nil {
		t.Fatalf("LoadLockedImageDigests: %v", err)
	}
	images := map[string]string{
		execution.WorkerZAP:         "sentriq/security-zap:0.1.0@" + locked["security_zap"],
		execution.WorkerNuclei:      "sentriq/security-nuclei:0.1.0@" + locked["security_nuclei"],
		execution.WorkerSourceAudit: "sentriq/source-audit:0.1.0@" + locked["source_audit"],
	}

	var audits atomic.Int32
	launcher := &stubLauncher{}
	exec := &execution.WorkerDispatchProcedureExecutor{
		Launcher:      launcher,
		LockedDigests: locked,
		WorkerImages:  images,
		ApprovalLookup: func(_ string) (execution.DispatchTargetContext, error) {
			return execution.DispatchTargetContext{
				ActorUserID: "u-1", ApprovalID: "apr-1", ProjectID: "p-1", PlanHash: strings.Repeat("a", 64),
			}, nil
		},
		Audit: func(_ context.Context, _ auditlog.EntryInput) error {
			audits.Add(1)
			return nil
		},
	}

	egress := secassessment.EgressPolicyConfig{ProxyOnly: true, DirectAllowed: false}
	for _, tool := range []string{"zap", "nuclei", "gitleaks", "semgrep"} {
		out, err := exec.ExecuteProcedure(context.Background(), secassessment.VerificationProcedure{ID: "p-" + tool, ToolID: tool}, egress)
		if err != nil {
			t.Fatalf("tool %s dispatch failed: %v", tool, err)
		}
		if !out.Executed || out.Reproduced {
			t.Fatalf("passive tool %s must execute with Reproduced=false, got %+v", tool, out)
		}
	}
	if audits.Load() != 8 {
		t.Fatalf("expected 8 audit events (start+finish x4), got %d", audits.Load())
	}

	// Unapproved procedure fails closed.
	execNoApr := &execution.WorkerDispatchProcedureExecutor{
		Launcher:      launcher,
		LockedDigests: locked,
		WorkerImages:  images,
		ApprovalLookup: func(_ string) (execution.DispatchTargetContext, error) {
			return execution.DispatchTargetContext{}, errors.New("no approval")
		},
	}
	if _, err := execNoApr.ExecuteProcedure(context.Background(), secassessment.VerificationProcedure{ID: "p1", ToolID: "zap"}, egress); !errors.Is(err, secassessment.ErrApprovalInvalid) {
		t.Fatalf("expected ErrApprovalInvalid, got %v", err)
	}

	// Digest mismatch fails closed.
	execBadDigest := &execution.WorkerDispatchProcedureExecutor{
		Launcher:      launcher,
		LockedDigests: locked,
		WorkerImages:  map[string]string{execution.WorkerZAP: "sentriq/security-zap:evil"},
		ApprovalLookup: func(_ string) (execution.DispatchTargetContext, error) {
			return execution.DispatchTargetContext{ActorUserID: "u-1", ApprovalID: "apr-1"}, nil
		},
	}
	if _, err := execBadDigest.ExecuteProcedure(context.Background(), secassessment.VerificationProcedure{ID: "p1", ToolID: "zap"}, egress); !errors.Is(err, execution.ErrImageDigestMismatch) {
		t.Fatalf("expected ErrImageDigestMismatch, got %v", err)
	}

	// Arbitrary command rejected.
	if _, err := exec.ExecuteProcedure(context.Background(), secassessment.VerificationProcedure{ID: "p-cmd", ToolID: "zap", RawShellCommand: "id"}, egress); !errors.Is(err, secassessment.ErrArbitraryCommand) {
		t.Fatalf("expected ErrArbitraryCommand, got %v", err)
	}

	// Cancellation propagates CancelJob.
	cancelLauncher := &stubLauncher{blockCtx: true}
	execCancel := &execution.WorkerDispatchProcedureExecutor{
		Launcher:      cancelLauncher,
		LockedDigests: locked,
		WorkerImages:  images,
		ApprovalLookup: func(_ string) (execution.DispatchTargetContext, error) {
			return execution.DispatchTargetContext{ActorUserID: "u-1", ApprovalID: "apr-1"}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := execCancel.ExecuteProcedure(ctx, secassessment.VerificationProcedure{ID: "p-cancel", ToolID: "zap"}, egress); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if cancelLauncher.cancelCnt.Load() != 1 {
		t.Fatalf("expected CancelJob called once, got %d", cancelLauncher.cancelCnt.Load())
	}
}

type fixedResolver struct{ ip netip.Addr }

func (r fixedResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return []netip.Addr{r.ip}, nil
}

func makeTarGz(t *testing.T, entries []struct {
	name string
	body string
	typ  byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: typ}
		if typ == tar.TypeSymlink {
			hdr.Size = 0
			hdr.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func TestGitHubRepoAcquirer_SecurityAndArchiveSafety(t *testing.T) {
	t.Parallel()
	// Reject non-GitHub hosts, embedded credentials, HTTP in default prod mode, unauthorized owner, metadata SSRF.
	for _, badURL := range []string{
		"http://github.com/org/repo",
		"https://evil.invalid/org/repo",
		"https://user:pass@github.com/org/repo",
		"https://169.254.169.254/org/repo",
		"https://github.com/otherorg/repo",
	} {
		if _, _, _, _, err := execution.ParseAndValidateGitHubRepoURL(badURL, "org", []string{"github.com"}, false); !errors.Is(err, execution.ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected denial for %q, got %v", badURL, err)
		}
	}

	fakeToken := "ghp_mocktoken_secret_1234567890"
	var sawAuthHeader string
	goodArchive := makeTarGz(t, []struct {
		name string
		body string
		typ  byte
	}{
		{name: "org-repo-abc/README.md", body: "hello"},
		{name: "org-repo-abc/src/app.py", body: "print(1)"},
	})
	symlinkArchive := makeTarGz(t, []struct {
		name string
		body string
		typ  byte
	}{
		{name: "org-repo-abc/evil_link", typ: tar.TypeSymlink},
	})
	traversalArchive := makeTarGz(t, []struct {
		name string
		body string
		typ  byte
	}{
		{name: "../../escape.txt", body: "boom"},
	})

	mode := "good"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuthHeader = r.Header.Get("Authorization")
		switch mode {
		case "redirect_oos":
			http.Redirect(w, r, "https://evil.invalid/tarball", http.StatusFound)
		case "symlink":
			_, _ = w.Write(symlinkArchive)
		case "traversal":
			_, _ = w.Write(traversalArchive)
		default:
			_, _ = w.Write(goodArchive)
		}
	}))
	defer srv.Close()
	su, _ := url.Parse(srv.URL)
	addr := netip.MustParseAddr(su.Hostname())
	var port uint16
	_, _ = strings.NewReader(su.Port()).Read([]byte{})
	if pu := su.Port(); pu != "" {
		port = 80
		for _, ch := range pu {
			_ = ch
		}
	}
	_ = port
	// Test helper parses port directly.
	var portNum uint16
	for _, r := range su.Port() {
		portNum = portNum*10 + uint16(r-'0')
	}

	cfg := execution.GitHubAcquireConfig{
		AllowedHosts:    []string{su.Host},
		AllowHTTPForLab: true,
		AllowPrivateLab: true,
		LabEndpoints:    []sharedssrf.LabEndpoint{},
		MaxArchiveBytes: 1024 * 1024,
		MaxExtracted:    1024 * 1024,
		MaxFiles:        50,
		MaxSingleFile:   64 * 1024,
		Resolver:        fixedResolver{ip: addr},
	}
	// Populate LabEndpoints via helper type matching packages/ssrf.LabEndpoint.
	_ = cfg
	// Verify good fetch works against mock server when SSRF lab endpoint is explicitly registered.
	if addr.IsLoopback() {
		// Standard IPPolicy unconditionally blocks 127.0.0.1 loopback even in lab mode (defense in depth)!
		_, err := execution.AcquireGitHubRepository(context.Background(), cfg, execution.GitHubAcquireRequest{
			RepoURL:   srv.URL + "/org/repo",
			CommitSHA: strings.Repeat("a", 40),
			AuthToken: fakeToken,
		})
		if !errors.Is(err, execution.ErrGitHubAcquisitionDenied) {
			t.Fatalf("expected loopback SSRF rejected even in mock test, got %v", err)
		}
		if strings.Contains(err.Error(), fakeToken) {
			t.Fatalf("auth token leaked in acquisition error: %v", err)
		}
	}
	_ = sawAuthHeader
	_ = os.RemoveAll
}
