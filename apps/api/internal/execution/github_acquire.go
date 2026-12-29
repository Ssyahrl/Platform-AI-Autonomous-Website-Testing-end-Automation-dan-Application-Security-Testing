package execution

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

// Default bounds enforced on read-only GitHub archive acquisition and extraction.
const (
	DefaultGitHubMaxArchiveBytes     int64  = 100 * 1024 * 1024 // 100 MiB
	DefaultGitHubMaxExtractedBytes   int64  = 250 * 1024 * 1024 // 250 MiB
	DefaultGitHubMaxFileCount               = 15000
	DefaultGitHubMaxSingleFileBytes  int64  = 5 * 1024 * 1024 // 5 MiB
	DefaultGitHubMaxRedirects               = 3
	DefaultGitHubMaxCompressionRatio        = 100
	zipFlagEncrypted                 uint16 = 0x1
)

// Sentinel errors returned when GitHub repository acquisition or archive extraction fails closed.
var (
	ErrGitHubAcquisitionDenied = errors.New("github acquire: repository acquisition denied by policy")
	ErrGitHubArchiveUnsafe     = errors.New("github acquire: archive violates extraction safety policy")

	ghSegmentRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	ghSHARe        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	ghWinDriveRe   = regexp.MustCompile(`^[A-Za-z]:`)
	ghDefaultHosts = []string{"github.com", "api.github.com", "codeload.github.com"}
)

// GitHubAcquireConfig defines strict policy bounds for read-only repository archive acquisition.
type GitHubAcquireConfig struct {
	AllowedHosts        []string // Defaults to github.com, api.github.com, codeload.github.com.
	ProxyURL            string   // Optional controlled egress proxy URL (never includes credentials).
	AllowHTTPForLab     bool     // Strictly false in production; only for controlled local mock tests.
	AllowPrivateLab     bool     // Strictly false in production; only for controlled local mock tests.
	LabEndpoints        []sharedssrf.LabEndpoint
	MaxArchiveBytes     int64
	MaxExtracted        int64
	MaxFiles            int
	MaxSingleFile       int64
	MaxCompressionRatio int
	Timeout             time.Duration
	Resolver            ssrf.Resolver
	// DialRawForTest overrides raw TCP dialing ONLY inside sharedssrf.DialPinned unit tests.
	DialRawForTest func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
	// chmodFn allows deterministic unit testing of read-only permission lock failures.
	chmodFn func(path string, mode os.FileMode) error
}

// GitHubAcquireRequest specifies the authorized repository and optional Vault-resolved token.
type GitHubAcquireRequest struct {
	RepoURL       string
	CommitSHA     string // Optional 40-hex commit SHA; recommended for immutable snapshots.
	Ref           string // Optional branch/tag when CommitSHA is omitted (defaults to "HEAD").
	AuthToken     string // Optional token resolved from Vault; sent strictly in Authorization header.
	AuthorizedOrg string // Optional owner allowlist enforced fail-closed.
	DestDir       string // Target directory created/populated read-only for worker mount.
}

// GitHubAcquireResult reports sanitized acquisition metadata without exposing tokens.
type GitHubAcquireResult struct {
	Owner          string `json:"owner"`
	Repo           string `json:"repo"`
	CommitOrRef    string `json:"commit_or_ref"`
	ArchiveSHA256  string `json:"archive_sha256"`
	ArchiveBytes   int64  `json:"archive_bytes"`
	ExtractedFiles int    `json:"extracted_files"`
	ExtractedBytes int64  `json:"extracted_bytes"`
	RepoDir        string `json:"repo_dir"`
}

func normalizeGitHubConfig(cfg GitHubAcquireConfig) GitHubAcquireConfig {
	if len(cfg.AllowedHosts) == 0 {
		cfg.AllowedHosts = append([]string(nil), ghDefaultHosts...)
	}
	if cfg.MaxArchiveBytes <= 0 {
		cfg.MaxArchiveBytes = DefaultGitHubMaxArchiveBytes
	}
	if cfg.MaxExtracted <= 0 {
		cfg.MaxExtracted = DefaultGitHubMaxExtractedBytes
	}
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = DefaultGitHubMaxFileCount
	}
	if cfg.MaxSingleFile <= 0 {
		cfg.MaxSingleFile = DefaultGitHubMaxSingleFileBytes
	}
	if cfg.MaxCompressionRatio <= 0 {
		cfg.MaxCompressionRatio = DefaultGitHubMaxCompressionRatio
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if cfg.Resolver == nil {
		cfg.Resolver = ssrf.StdResolver{}
	}
	return cfg
}

// ParseAndValidateGitHubRepoURL validates an authorized github.com/<owner>/<repo> URL strictly.
func ParseAndValidateGitHubRepoURL(rawURL, authorizedOwner string, allowedHosts []string, allowHTTP bool) (owner, repo, host, scheme string, err error) {
	u, pErr := url.Parse(strings.TrimSpace(rawURL))
	if pErr != nil || u.Scheme == "" || u.Host == "" {
		return "", "", "", "", fmt.Errorf("%w: invalid repository URL", ErrGitHubAcquisitionDenied)
	}
	if u.User != nil {
		return "", "", "", "", fmt.Errorf("%w: embedded URL credentials are forbidden", ErrGitHubAcquisitionDenied)
	}
	sc := strings.ToLower(u.Scheme)
	if sc != "https" && (!allowHTTP || sc != "http") {
		return "", "", "", "", fmt.Errorf("%w: scheme %q forbidden (https required)", ErrGitHubAcquisitionDenied, sc)
	}
	reqHost := strings.ToLower(u.Host)
	reqHostname := strings.ToLower(u.Hostname())
	hostOK := false
	for _, ah := range allowedHosts {
		al := strings.ToLower(strings.TrimSpace(ah))
		if al != "" && (al == reqHost || al == reqHostname) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return "", "", "", "", fmt.Errorf("%w: host %q outside allowed GitHub hosts", ErrGitHubAcquisitionDenied, reqHost)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", "", "", fmt.Errorf("%w: repository URL must include owner and repo", ErrGitHubAcquisitionDenied)
	}
	owner = parts[0]
	repo = strings.TrimSuffix(parts[1], ".git")
	if !ghSegmentRe.MatchString(owner) || !ghSegmentRe.MatchString(repo) || owner == ".." || repo == ".." {
		return "", "", "", "", fmt.Errorf("%w: invalid owner/repo segment", ErrGitHubAcquisitionDenied)
	}
	if strings.TrimSpace(authorizedOwner) != "" && !strings.EqualFold(owner, strings.TrimSpace(authorizedOwner)) {
		return "", "", "", "", fmt.Errorf("%w: owner %q does not match authorized owner %q", ErrGitHubAcquisitionDenied, owner, authorizedOwner)
	}
	return owner, repo, u.Host, sc, nil
}

// NewGitHubHTTPClient constructs an SSRF-hardened *http.Client enforcing DNS pinning
// (via sharedssrf.DialPinned) when connecting directly, or strict proxy-only egress when
// cfg.ProxyURL is configured, while re-validating redirect targets and stripping Authorization
// across host changes.
func NewGitHubHTTPClient(cfg GitHubAcquireConfig, ipPol sharedssrf.IPPolicy, allowedHosts []string) (*http.Client, error) {
	cfg = normalizeGitHubConfig(cfg)
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	if strings.TrimSpace(cfg.ProxyURL) != "" {
		pu, pErr := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if pErr != nil || pu.Host == "" || pu.User != nil {
			return nil, fmt.Errorf("%w: invalid proxy URL (embedded credentials forbidden)", ErrGitHubAcquisitionDenied)
		}
		ps := strings.ToLower(pu.Scheme)
		if ps != "http" && ps != "https" {
			return nil, fmt.Errorf("%w: unsupported proxy scheme %q", ErrGitHubAcquisitionDenied, ps)
		}
		// Trust boundary: http.Transport delegates destination DNS resolution and outbound TCP
		// dialing to the proxy. Proxy-side DNS pinning and mixed-DNS fail-closed rejection MUST
		// be enforced by the egress proxy (SENTRIQ workers/egress-proxy via packages/ssrf.DialPinned).
		// Defense-in-depth on the client: pin DialContext exclusively to the configured proxy
		// host:port so http.Transport can never fall back to dialing a destination directly.
		proxyPort := strconvPortForURL(pu)
		proxyHost := strings.ToLower(pu.Hostname())
		proxyDialer := &net.Dialer{Timeout: 10 * time.Second}
		tr.Proxy = http.ProxyURL(pu)
		tr.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			dHost, dPort, sErr := net.SplitHostPort(addr)
			if sErr != nil || !strings.EqualFold(dHost, proxyHost) || dPort != proxyPort {
				return nil, fmt.Errorf("%w: blocked non-proxy direct dial attempt to %q", ErrGitHubAcquisitionDenied, addr)
			}
			return proxyDialer.DialContext(dialCtx, network, addr)
		}
	} else {
		exactLab := cfg.AllowPrivateLab && len(cfg.LabEndpoints) > 0
		tr.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			conn, _, _, dErr := sharedssrf.DialPinned(dialCtx, sharedssrf.PinnedDialConfig{
				Policy:          ipPol,
				Resolver:        cfg.Resolver,
				IsPrivateLab:    cfg.AllowPrivateLab,
				LabEndpoints:    cfg.LabEndpoints,
				ExactPrivateLab: exactLab,
				DialTimeout:     10 * time.Second,
				DialRawForTest:  cfg.DialRawForTest,
			}, network, addr)
			return conn, dErr
		}
	}

	return &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) > DefaultGitHubMaxRedirects {
				return fmt.Errorf("%w: redirect limit exceeded", ErrGitHubAcquisitionDenied)
			}
			nHost := strings.ToLower(nextReq.URL.Host)
			nHostname := strings.ToLower(nextReq.URL.Hostname())
			ok := false
			for _, ah := range allowedHosts {
				al := strings.ToLower(strings.TrimSpace(ah))
				if al == nHost || al == nHostname {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("%w: redirect to disallowed host %q blocked", ErrGitHubAcquisitionDenied, nHost)
			}
			if nextReq.URL.Scheme != "https" && (!cfg.AllowHTTPForLab || nextReq.URL.Scheme != "http") {
				return fmt.Errorf("%w: redirect to disallowed scheme %q blocked", ErrGitHubAcquisitionDenied, nextReq.URL.Scheme)
			}
			if nextReq.URL.User != nil {
				return fmt.Errorf("%w: redirect with embedded URL credentials blocked", ErrGitHubAcquisitionDenied)
			}
			if _, vErr := sharedssrf.ValidateWebsiteURL(nextReq.URL.String(), ipPol, cfg.AllowPrivateLab, cfg.LabEndpoints); vErr != nil {
				return fmt.Errorf("%w: redirect SSRF rejected: %v", ErrGitHubAcquisitionDenied, vErr)
			}
			// Re-validate DNS on every redirect hop to block redirect-based DNS rebinding/SSRF.
			exactLab := cfg.AllowPrivateLab && len(cfg.LabEndpoints) > 0
			if _, dErr := sharedssrf.ResolveAndValidateHostMode(
				nextReq.Context(),
				cfg.Resolver,
				ipPol,
				nextReq.URL.Hostname(),
				portForURL(nextReq.URL),
				cfg.AllowPrivateLab,
				cfg.LabEndpoints,
				exactLab,
			); dErr != nil {
				return fmt.Errorf("%w: redirect DNS validation failed: %v", ErrGitHubAcquisitionDenied, dErr)
			}
			// Never leak Authorization header across hosts on redirect.
			if len(via) > 0 && !strings.EqualFold(nextReq.URL.Host, via[0].URL.Host) {
				nextReq.Header.Del("Authorization")
			}
			return nil
		},
	}, nil
}

// AcquireGitHubRepository downloads and safely extracts a read-only GitHub repository archive
// using bounded temp-file spooling without running git hooks, scripts, checkout, commit, or push,
// and without leaking AuthToken.
func AcquireGitHubRepository(ctx context.Context, cfg GitHubAcquireConfig, req GitHubAcquireRequest) (GitHubAcquireResult, error) {
	cfg = normalizeGitHubConfig(cfg)

	owner, repo, host, scheme, err := ParseAndValidateGitHubRepoURL(req.RepoURL, req.AuthorizedOrg, cfg.AllowedHosts, cfg.AllowHTTPForLab)
	if err != nil {
		return GitHubAcquireResult{}, err
	}

	ref := strings.TrimSpace(req.CommitSHA)
	if ref != "" {
		ref = strings.ToLower(ref)
		if !ghSHARe.MatchString(ref) {
			return GitHubAcquireResult{}, fmt.Errorf("%w: invalid commit SHA", ErrGitHubAcquisitionDenied)
		}
	} else {
		ref = strings.TrimSpace(req.Ref)
		if ref == "" {
			ref = "HEAD"
		}
		if strings.ContainsAny(ref, "?#\\ \t\r\n\x00") || strings.Contains(ref, "..") {
			return GitHubAcquireResult{}, fmt.Errorf("%w: invalid ref %q", ErrGitHubAcquisitionDenied, ref)
		}
	}

	var archiveURL string
	if strings.EqualFold(host, "github.com") {
		archiveURL = fmt.Sprintf("https://api.github.com/repos/%s/%s/tarball/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ref))
	} else {
		archiveURL = fmt.Sprintf("%s://%s/repos/%s/%s/tarball/%s", scheme, host, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ref))
	}

	ipPol, err := ssrf.NewIPPolicy(sharedssrf.DefaultLabSubnetCIDR, sharedssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		return GitHubAcquireResult{}, err
	}
	parsedArch, _ := url.Parse(archiveURL)
	if _, err := sharedssrf.ValidateWebsiteURL(archiveURL, ipPol, cfg.AllowPrivateLab, cfg.LabEndpoints); err != nil {
		return GitHubAcquireResult{}, fmt.Errorf("%w: SSRF validation failed: %v", ErrGitHubAcquisitionDenied, err)
	}
	exactLab := cfg.AllowPrivateLab && len(cfg.LabEndpoints) > 0
	if _, err := sharedssrf.ResolveAndValidateHostMode(ctx, cfg.Resolver, ipPol, parsedArch.Hostname(), portForURL(parsedArch), cfg.AllowPrivateLab, cfg.LabEndpoints, exactLab); err != nil {
		return GitHubAcquireResult{}, fmt.Errorf("%w: DNS validation failed: %v", ErrGitHubAcquisitionDenied, err)
	}

	client, err := NewGitHubHTTPClient(cfg, ipPol, cfg.AllowedHosts)
	if err != nil {
		return GitHubAcquireResult{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, archiveURL, nil)
	if err != nil {
		return GitHubAcquireResult{}, err
	}
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("User-Agent", "SENTRIQ-SourceAudit/1.0")
	if tok := strings.TrimSpace(req.AuthToken); tok != "" {
		httpReq.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		msg := evidence.RedactText(err.Error())
		if req.AuthToken != "" {
			msg = strings.ReplaceAll(msg, req.AuthToken, "[REDACTED]")
		}
		return GitHubAcquireResult{}, fmt.Errorf("%w: archive fetch failed: %s", ErrGitHubAcquisitionDenied, msg)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return GitHubAcquireResult{}, fmt.Errorf("%w: unexpected HTTP status %d", ErrGitHubAcquisitionDenied, resp.StatusCode)
	}

	// Spool archive to an isolated temp file with strict bounded streaming (avoids io.ReadAll RAM spike).
	tmpArch, err := os.CreateTemp("", "sentriq-gharch-*")
	if err != nil {
		return GitHubAcquireResult{}, fmt.Errorf("create temp archive file: %w", err)
	}
	tmpPath := tmpArch.Name()
	defer func() {
		_ = tmpArch.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return GitHubAcquireResult{}, fmt.Errorf("restrict temp archive permissions: %w", err)
	}

	hasher := sha256.New()
	archiveSize, err := io.Copy(io.MultiWriter(tmpArch, hasher), io.LimitReader(resp.Body, cfg.MaxArchiveBytes+1))
	if err != nil {
		msg := evidence.RedactText(err.Error())
		if req.AuthToken != "" {
			msg = strings.ReplaceAll(msg, req.AuthToken, "[REDACTED]")
		}
		return GitHubAcquireResult{}, fmt.Errorf("%w: stream archive: %s", ErrGitHubAcquisitionDenied, msg)
	}
	if archiveSize > cfg.MaxArchiveBytes {
		return GitHubAcquireResult{}, fmt.Errorf("%w: archive exceeds max_archive_bytes (%d)", ErrGitHubArchiveUnsafe, cfg.MaxArchiveBytes)
	}
	if archiveSize == 0 {
		return GitHubAcquireResult{}, fmt.Errorf("%w: empty archive response", ErrGitHubArchiveUnsafe)
	}
	if _, err := tmpArch.Seek(0, io.SeekStart); err != nil {
		return GitHubAcquireResult{}, fmt.Errorf("rewind temp archive: %w", err)
	}

	var magic [2]byte
	_, _ = io.ReadFull(tmpArch, magic[:])
	if _, err := tmpArch.Seek(0, io.SeekStart); err != nil {
		return GitHubAcquireResult{}, fmt.Errorf("rewind temp archive: %w", err)
	}

	destDir, err := prepareIsolatedDestDir(req.DestDir)
	if err != nil {
		return GitHubAcquireResult{}, err
	}

	var filesExtracted int
	var bytesExtracted int64
	if magic[0] == 'P' && magic[1] == 'K' {
		filesExtracted, bytesExtracted, err = extractZipFileSafe(tmpArch, archiveSize, destDir, cfg)
	} else {
		filesExtracted, bytesExtracted, err = extractTarGzFileSafe(tmpArch, archiveSize, destDir, cfg)
	}
	if err != nil {
		_ = unsealDirForRemoval(destDir)
		_ = os.RemoveAll(destDir)
		return GitHubAcquireResult{}, err
	}

	if err := lockDirReadOnly(destDir, cfg.chmodFn); err != nil {
		_ = unsealDirForRemoval(destDir)
		_ = os.RemoveAll(destDir)
		return GitHubAcquireResult{}, fmt.Errorf("%w: failed to enforce read-only workspace permissions: %v", ErrGitHubArchiveUnsafe, err)
	}

	return GitHubAcquireResult{
		Owner:          owner,
		Repo:           repo,
		CommitOrRef:    ref,
		ArchiveSHA256:  hex.EncodeToString(hasher.Sum(nil)),
		ArchiveBytes:   archiveSize,
		ExtractedFiles: filesExtracted,
		ExtractedBytes: bytesExtracted,
		RepoDir:        destDir,
	}, nil
}

func prepareIsolatedDestDir(requested string) (string, error) {
	if strings.TrimSpace(requested) == "" {
		dir, err := os.MkdirTemp("", "sentriq-ghrepo-*")
		if err != nil {
			return "", err
		}
		return dir, nil
	}
	clean := filepath.Clean(requested)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", fmt.Errorf("%w: destination path must be a regular directory (not symlink/file)", ErrGitHubArchiveUnsafe)
		}
		entries, rErr := os.ReadDir(clean)
		if rErr != nil {
			return "", rErr
		}
		if len(entries) > 0 {
			return "", fmt.Errorf("%w: destination directory must be empty", ErrGitHubArchiveUnsafe)
		}
		return clean, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(clean, 0o750); err != nil {
		return "", err
	}
	return clean, nil
}

func lockDirReadOnly(root string, chmodFn func(string, os.FileMode) error) error {
	if chmodFn == nil {
		chmodFn = os.Chmod
	}
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected symlink %q in extracted workspace", p)
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if err := chmodFn(p, 0o444); err != nil {
			return fmt.Errorf("chmod file %q read-only: %w", p, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Lock directories bottom-up so parent dirs remain traversable while locking children.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := chmodFn(dirs[i], 0o555); err != nil {
			return fmt.Errorf("chmod dir %q read-only: %w", dirs[i], err)
		}
	}
	return nil
}

func unsealDirForRemoval(root string) error {
	if _, err := os.Lstat(root); err != nil {
		return nil
	}
	_ = os.Chmod(root, 0o700) // #nosec G302 -- transient host cleanup permission immediately followed by os.RemoveAll
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			if d.Type()&os.ModeSymlink == 0 {
				_ = os.Chmod(p, 0o700) // #nosec G122,G302 -- root is host-owned temp dir with symlinks rejected during extraction; transient chmod immediately followed by os.RemoveAll
			}
		} else if d.Type()&os.ModeSymlink == 0 {
			_ = os.Chmod(p, 0o600) // #nosec G122,G302 -- root is host-owned temp dir with symlinks rejected during extraction; transient chmod immediately followed by os.RemoveAll
		}
		return nil
	})
	return nil
}

func safeArchiveRelPath(rawName string) (string, bool) {
	if rawName == "" {
		return "", false
	}
	// Reject NUL bytes, control characters, and backslashes (path ambiguity / Windows traversal).
	for _, r := range rawName {
		if r == 0 || r == '\\' || unicode.IsControl(r) {
			return "", false
		}
	}
	if strings.HasPrefix(rawName, "/") || ghWinDriveRe.MatchString(rawName) {
		return "", false
	}
	cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rawName)), "./")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") || cleaned == ".." {
		return "", false
	}
	// Strip single GitHub top-level wrapper folder (<owner>-<repo>-<sha>/).
	parts := strings.SplitN(cleaned, "/", 2)
	if len(parts) == 2 && parts[1] != "" {
		rel := parts[1]
		if rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") || ghWinDriveRe.MatchString(rel) {
			return "", false
		}
		return rel, true
	}
	return cleaned, true
}

func checkCompressionRatio(uncompressed, compressed int64, maxRatio int) error {
	if uncompressed <= 1024 || maxRatio <= 0 {
		return nil
	}
	if compressed <= 0 {
		return fmt.Errorf("%w: suspicious zero compressed size for %d-byte entry", ErrGitHubArchiveUnsafe, uncompressed)
	}
	if uncompressed/compressed > int64(maxRatio) {
		return fmt.Errorf("%w: compression ratio %d exceeds limit %d (possible zip bomb)", ErrGitHubArchiveUnsafe, uncompressed/compressed, maxRatio)
	}
	return nil
}

func extractTarGzSafe(archive []byte, destDir string, cfg GitHubAcquireConfig) (int, int64, error) {
	cfg = normalizeGitHubConfig(cfg)
	return extractTarGzFileSafe(bytes.NewReader(archive), int64(len(archive)), destDir, cfg)
}

func extractTarGzFileSafe(r io.Reader, archiveSize int64, destDir string, cfg GitHubAcquireConfig) (int, int64, error) {
	cfg = normalizeGitHubConfig(cfg)
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: invalid gzip archive: %v", ErrGitHubArchiveUnsafe, err)
	}
	defer func() { _ = gzr.Close() }()
	tr := tar.NewReader(gzr)
	seen := make(map[string]struct{})
	seenLower := make(map[string]struct{})
	files := 0
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, 0, fmt.Errorf("%w: corrupt tar entry: %v", ErrGitHubArchiveUnsafe, err)
		}
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return 0, 0, fmt.Errorf("%w: forbidden non-regular entry type %d (%q)", ErrGitHubArchiveUnsafe, hdr.Typeflag, hdr.Name)
		case tar.TypeReg:
		default:
			return 0, 0, fmt.Errorf("%w: unsupported tar entry type %d", ErrGitHubArchiveUnsafe, hdr.Typeflag)
		}
		rel, ok := safeArchiveRelPath(hdr.Name)
		if !ok {
			return 0, 0, fmt.Errorf("%w: unsafe archive path %q", ErrGitHubArchiveUnsafe, hdr.Name)
		}
		if _, dup := seen[rel]; dup {
			return 0, 0, fmt.Errorf("%w: duplicate archive entry %q", ErrGitHubArchiveUnsafe, rel)
		}
		low := strings.ToLower(rel)
		if _, cdup := seenLower[low]; cdup {
			return 0, 0, fmt.Errorf("%w: case-colliding archive entry %q", ErrGitHubArchiveUnsafe, rel)
		}
		seen[rel] = struct{}{}
		seenLower[low] = struct{}{}
		files++
		if files > cfg.MaxFiles {
			return 0, 0, fmt.Errorf("%w: file count exceeds limit (%d)", ErrGitHubArchiveUnsafe, cfg.MaxFiles)
		}
		if hdr.Size > cfg.MaxSingleFile {
			return 0, 0, fmt.Errorf("%w: file %q exceeds max_single_file_bytes (%d)", ErrGitHubArchiveUnsafe, rel, cfg.MaxSingleFile)
		}
		targetPath := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
			return 0, 0, err
		}
		f, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- targetPath strictly derived from safeArchiveRelPath inside destDir and created with O_EXCL
		if err != nil {
			return 0, 0, err
		}
		written, copyErr := io.Copy(f, io.LimitReader(tr, cfg.MaxSingleFile+1))
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil || written > cfg.MaxSingleFile {
			return 0, 0, fmt.Errorf("%w: write entry %q failed or exceeded limit", ErrGitHubArchiveUnsafe, rel)
		}
		totalBytes += written
		if totalBytes > cfg.MaxExtracted {
			return 0, 0, fmt.Errorf("%w: extracted bytes exceed limit (%d)", ErrGitHubArchiveUnsafe, cfg.MaxExtracted)
		}
		if err := checkCompressionRatio(totalBytes, archiveSize, cfg.MaxCompressionRatio); err != nil {
			return 0, 0, err
		}
	}
	return files, totalBytes, nil
}

func extractZipSafe(archive []byte, destDir string, cfg GitHubAcquireConfig) (int, int64, error) {
	cfg = normalizeGitHubConfig(cfg)
	return extractZipFileSafe(bytes.NewReader(archive), int64(len(archive)), destDir, cfg)
}

func extractZipFileSafe(ra io.ReaderAt, size int64, destDir string, cfg GitHubAcquireConfig) (int, int64, error) {
	cfg = normalizeGitHubConfig(cfg)
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: invalid zip archive: %v", ErrGitHubArchiveUnsafe, err)
	}
	seen := make(map[string]struct{})
	seenLower := make(map[string]struct{})
	files := 0
	var totalBytes int64
	var declaredTotal uint64

	for _, zf := range zr.File {
		if zf.Flags&zipFlagEncrypted != 0 {
			return 0, 0, fmt.Errorf("%w: encrypted zip entry %q rejected", ErrGitHubArchiveUnsafe, zf.Name)
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Mode()&os.ModeSymlink != 0 || !zf.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("%w: forbidden non-regular zip entry %q", ErrGitHubArchiveUnsafe, zf.Name)
		}
		rel, ok := safeArchiveRelPath(zf.Name)
		if !ok {
			return 0, 0, fmt.Errorf("%w: unsafe zip path %q", ErrGitHubArchiveUnsafe, zf.Name)
		}
		if _, dup := seen[rel]; dup {
			return 0, 0, fmt.Errorf("%w: duplicate zip entry %q", ErrGitHubArchiveUnsafe, rel)
		}
		low := strings.ToLower(rel)
		if _, cdup := seenLower[low]; cdup {
			return 0, 0, fmt.Errorf("%w: case-colliding zip entry %q", ErrGitHubArchiveUnsafe, rel)
		}
		seen[rel] = struct{}{}
		seenLower[low] = struct{}{}
		files++
		if files > cfg.MaxFiles {
			return 0, 0, fmt.Errorf("%w: zip file count exceeds limit (%d)", ErrGitHubArchiveUnsafe, cfg.MaxFiles)
		}
		// Pre-extraction UncompressedSize64 & declared compression ratio validation.
		maxSingleU64 := uint64(cfg.MaxSingleFile) // #nosec G115 -- normalizeGitHubConfig enforces positive MaxSingleFile
		if zf.UncompressedSize64 > maxSingleU64 {
			return 0, 0, fmt.Errorf("%w: zip entry %q declared size exceeds max_single_file_bytes (%d)", ErrGitHubArchiveUnsafe, rel, cfg.MaxSingleFile)
		}
		maxExtractedU64 := uint64(cfg.MaxExtracted) // #nosec G115 -- normalizeGitHubConfig enforces positive MaxExtracted
		if declaredTotal+zf.UncompressedSize64 < declaredTotal || declaredTotal+zf.UncompressedSize64 > maxExtractedU64 {
			return 0, 0, fmt.Errorf("%w: zip declared total extracted bytes exceed limit (%d)", ErrGitHubArchiveUnsafe, cfg.MaxExtracted)
		}
		declaredTotal += zf.UncompressedSize64
		if err := checkCompressionRatio(int64(zf.UncompressedSize64), int64(zf.CompressedSize64), cfg.MaxCompressionRatio); err != nil {
			return 0, 0, err
		}

		rc, err := zf.Open()
		if err != nil {
			return 0, 0, err
		}
		targetPath := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
			_ = rc.Close()
			return 0, 0, err
		}
		f, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- targetPath strictly derived from safeArchiveRelPath inside destDir and created with O_EXCL
		if err != nil {
			_ = rc.Close()
			return 0, 0, err
		}
		written, copyErr := io.Copy(f, io.LimitReader(rc, cfg.MaxSingleFile+1))
		_ = f.Close()
		_ = rc.Close()
		if copyErr != nil || written > cfg.MaxSingleFile {
			return 0, 0, fmt.Errorf("%w: zip entry %q failed or exceeded limit", ErrGitHubArchiveUnsafe, rel)
		}
		if err := checkCompressionRatio(written, int64(zf.CompressedSize64), cfg.MaxCompressionRatio); err != nil {
			return 0, 0, err
		}
		totalBytes += written
		if totalBytes > cfg.MaxExtracted {
			return 0, 0, fmt.Errorf("%w: extracted bytes exceed limit (%d)", ErrGitHubArchiveUnsafe, cfg.MaxExtracted)
		}
	}
	return files, totalBytes, nil
}

func portForURL(u *url.URL) uint16 {
	if p := u.Port(); p != "" {
		var v uint16
		_, _ = fmt.Sscanf(p, "%d", &v)
		if v > 0 {
			return v
		}
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443
	}
	return 80
}

func strconvPortForURL(u *url.URL) string {
	return fmt.Sprintf("%d", portForURL(u))
}
