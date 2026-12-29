package execution

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// ProxyContactCallbackPath matches workers/egress-proxy/internal/control.DefaultContactPath.
	ProxyContactCallbackPath = "/v1/internal/proxy/target-contacted"
	// ProxySignatureHeader matches workers/egress-proxy/internal/control.HeaderProxySignature.
	ProxySignatureHeader = "X-Sentriq-Proxy-Signature"
)

// ProxyLabEndpoint mirrors packages/ssrf.LabEndpoint for lease registration over admin.sock.
type ProxyLabEndpoint struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// ProxyLeaseRegisterRequest matches workers/egress-proxy/internal/lease.RegisterRequest.
type ProxyLeaseRegisterRequest struct {
	ExecutionID         string             `json:"execution_id"`
	Token               string             `json:"token"` // #nosec G117 -- serialized strictly over 0600 admin Unix socket
	IsPrivateLab        bool               `json:"is_private_lab"`
	PrivateLabEndpoints []ProxyLabEndpoint `json:"private_lab_endpoints,omitempty"`
	AllowedHosts        []string           `json:"allowed_hosts"`
	IncludePaths        []string           `json:"include_paths"`
	ExcludePaths        []string           `json:"exclude_paths"`
	AllowedMethods       []string           `json:"allowed_methods"`
	AllowedAuthPostPaths []string           `json:"allowed_auth_post_paths,omitempty"`
	AllowActiveScan      bool               `json:"allow_active_scan"`
	MaxRequestsPerSec   int                `json:"max_requests_per_sec,omitempty"`
	TTLSeconds          int                `json:"ttl_seconds,omitempty"`
}

// ProxyContactNotification matches workers/egress-proxy/internal/proxy.ContactNotification.
type ProxyContactNotification struct {
	ExecutionID string `json:"execution_id"`
	DestHost    string `json:"dest_host"`
	DestIP      string `json:"dest_ip"`
	DestPort    uint16 `json:"dest_port"`
	Protocol    string `json:"protocol"`
}

// TargetContactMarker abstracts synchronous target_contacted=true DB persistence.
type TargetContactMarker interface {
	MarkTargetContacted(ctx context.Context, jobID string) (Job, error)
}

// deriveAllowedAuthPostPaths returns strictly bounded exact auth POST paths for E6-T02c
// opt-in authenticated discovery leases while keeping JobSpec(1.2) allowed_methods read-only.
func deriveAllowedAuthPostPaths(params map[string]any) []string {
	if len(params) == 0 {
		return nil
	}
	rawAuth, ok := params["auth_discovery"].(map[string]any)
	if !ok {
		return nil
	}
	enabled, _ := rawAuth["enabled"].(bool)
	if !enabled {
		return nil
	}
	seen := make(map[string]struct{}, 3)
	out := make([]string, 0, 3)
	addPath := func(candidate, fallback string) {
		p := strings.TrimSpace(candidate)
		if p == "" {
			p = fallback
		}
		if p == "" || p == "/" || !strings.HasPrefix(p, "/") || len(p) > 128 {
			return
		}
		if strings.ContainsAny(p, "*?#\\ \t\r\n") || strings.Contains(p, "..") || strings.Contains(p, "//") {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	loginPath, _ := rawAuth["login_path"].(string)
	addPath(loginPath, "/login")
	if allowReg, _ := rawAuth["allow_dummy_registration"].(bool); allowReg {
		regPath, _ := rawAuth["register_path"].(string)
		addPath(regPath, "/register")
	}
	logoutOnFinish := true
	if rawLogout, exists := rawAuth["logout_on_finish"]; exists {
		if b, ok := rawLogout.(bool); ok {
			logoutOnFinish = b
		}
	}
	if logoutOnFinish {
		logoutPath, _ := rawAuth["logout_path"].(string)
		addPath(logoutPath, "/logout")
	}
	return out
}

// BuildProxyLeaseRequest constructs a proxy lease strictly from the Dual Gate #2 verified snapshot.
func BuildProxyLeaseRequest(verified VerifiedExecutionContext, proxyToken string, ttlSeconds int) ProxyLeaseRegisterRequest {
	snap := verified.Snapshot
	endpoints := make([]ProxyLabEndpoint, 0, len(snap.Target.PrivateLabEndpoints))
	for _, ep := range snap.Target.PrivateLabEndpoints {
		endpoints = append(endpoints, ProxyLabEndpoint{
			Host: ep.Host,
			IP:   ep.IP,
			Port: ep.Port,
		})
	}
	if ttlSeconds <= 0 {
		ttlSeconds = verified.Job.TimeoutSeconds + 120
	}
	return ProxyLeaseRegisterRequest{
		ExecutionID:         verified.Job.ID,
		Token:               proxyToken,
		IsPrivateLab:        snap.Target.IsPrivateLab,
		PrivateLabEndpoints: endpoints,
		AllowedHosts:        append([]string(nil), snap.Scope.AllowedHosts...),
		IncludePaths:        append([]string(nil), snap.Scope.IncludePaths...),
		ExcludePaths:        append([]string(nil), snap.Scope.ExcludePaths...),
		AllowedMethods:       append([]string(nil), snap.Scope.AllowedMethods...),
		AllowedAuthPostPaths: deriveAllowedAuthPostPaths(snap.Plan.Parameters),
		AllowActiveScan:      snap.Scope.AllowActiveScan,
		MaxRequestsPerSec:   snap.Scope.MaxRequestsPerSec,
		TTLSeconds:          ttlSeconds,
	}
}

// ProxyAdminClient talks strictly over a 0600 Unix domain socket (never TCP/public networks)
// to register and revoke ephemeral per-execution leases on an Egress Proxy container.
type ProxyAdminClient struct {
	socketPath string
	adminToken string
	client     *http.Client
}

// NewProxyAdminClient builds a Unix-socket client for proxy admin.sock.
func NewProxyAdminClient(socketPath, adminToken string, timeout time.Duration) (*ProxyAdminClient, error) {
	clean := filepath.Clean(strings.TrimSpace(socketPath))
	if clean == "" || clean == "." || !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("%w: admin socket path must be clean and absolute", ErrValidation)
	}
	if len(clean) > 104 {
		return nil, fmt.Errorf("%w: admin socket path (%d bytes) exceeds 104-byte OS sun_path limit: %s", ErrValidation, len(clean), clean)
	}
	if strings.TrimSpace(adminToken) == "" {
		return nil, fmt.Errorf("%w: admin token must not be empty", ErrValidation)
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", clean)
		},
		DisableKeepAlives: true,
	}
	return &ProxyAdminClient{
		socketPath: clean,
		adminToken: adminToken,
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
		},
	}, nil
}

// WaitReady polls GET /healthz over admin.sock until the proxy accepts connections or ctx expires.
func (c *ProxyAdminClient) WaitReady(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://sentriq-proxy-unix/healthz", nil)
		if err != nil {
			return err
		}
		resp, err := c.client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// RegisterLease creates or replaces an execution's egress lease inside the proxy over admin.sock.
func (c *ProxyAdminClient) RegisterLease(ctx context.Context, leaseReq ProxyLeaseRegisterRequest) error {
	raw, err := json.Marshal(leaseReq)
	if err != nil {
		return fmt.Errorf("marshal proxy lease: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://sentriq-proxy-unix/v1/leases", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build register lease request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("register proxy lease over %s: %w", c.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("proxy rejected lease registration (status=%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// RevokeLease idempotently revokes executionID's egress lease over admin.sock.
func (c *ProxyAdminClient) RevokeLease(ctx context.Context, executionID string) error {
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return ErrValidation
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://sentriq-proxy-unix/v1/leases/"+execID, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.adminToken)

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("revoke proxy lease over %s: %w", c.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("proxy revoke lease returned HTTP %d", resp.StatusCode)
}

// TargetContactServer serves synchronous HMAC-SHA256-authenticated contact.sock callbacks
// from the Egress Proxy to record execution_jobs.target_contacted = true prior to byte forwarding.
type TargetContactServer struct {
	socketPath string
	server     *http.Server
	listener   net.Listener
	closeOnce  sync.Once
}

// StartTargetContactServer binds socketPath (0600), enforces HMAC-SHA256 signature verification,
// checks optional expectedExecutionID binding, and synchronously persists MarkTargetContacted.
func StartTargetContactServer(
	socketPath string,
	expectedExecutionID string,
	hmacSecret string,
	marker TargetContactMarker,
	logger *slog.Logger,
) (*TargetContactServer, error) {
	clean := filepath.Clean(strings.TrimSpace(socketPath))
	if clean == "" || clean == "." || !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("%w: contact socket path must be clean and absolute", ErrValidation)
	}
	if len(clean) > 104 {
		return nil, fmt.Errorf("%w: contact socket path (%d bytes) exceeds 104-byte OS sun_path limit: %s", ErrValidation, len(clean), clean)
	}
	if strings.TrimSpace(hmacSecret) == "" {
		return nil, fmt.Errorf("%w: contact HMAC secret must not be empty", ErrValidation)
	}
	if marker == nil {
		return nil, fmt.Errorf("%w: target contact marker must not be nil", ErrValidation)
	}
	var expectedExecNorm string
	if strings.TrimSpace(expectedExecutionID) != "" {
		norm, ok := project.NormalizeUUID(expectedExecutionID)
		if !ok {
			return nil, fmt.Errorf("%w: invalid expected execution_id", ErrValidation)
		}
		expectedExecNorm = norm
	}
	if logger == nil {
		logger = slog.Default()
	}

	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create contact socket dir: %w", err)
	}
	_ = os.Remove(clean)
	ln, err := net.Listen("unix", clean)
	if err != nil {
		return nil, fmt.Errorf("listen contact unix socket %s: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("chmod contact socket: %w", err)
	}

	secretBytes := []byte(hmacSecret)
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+ProxyContactCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		sigHex := strings.TrimSpace(r.Header.Get(ProxySignatureHeader))
		if !verifyHMACSHA256Hex(secretBytes, body, sigHex) {
			logger.Warn("proxy_contact_invalid_hmac", slog.String("expected_execution_id", expectedExecNorm))
			http.Error(w, "invalid proxy signature", http.StatusUnauthorized)
			return
		}

		var note ProxyContactNotification
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&note); err != nil || dec.More() {
			http.Error(w, "malformed contact payload", http.StatusBadRequest)
			return
		}
		normID, ok := project.NormalizeUUID(note.ExecutionID)
		if !ok {
			http.Error(w, "invalid execution_id", http.StatusBadRequest)
			return
		}
		if expectedExecNorm != "" && normID != expectedExecNorm {
			logger.Warn("proxy_contact_execution_mismatch",
				slog.String("expected_execution_id", expectedExecNorm),
				slog.String("got_execution_id", normID),
			)
			http.Error(w, "execution_id mismatch", http.StatusForbidden)
			return
		}

		if _, err := marker.MarkTargetContacted(r.Context(), normID); err != nil {
			logger.Error("proxy_contact_persist_failed",
				slog.String("execution_id", normID),
				slog.String("error", err.Error()),
			)
			http.Error(w, "failed to record target_contacted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			logger.Warn("proxy_contact_socket_serve_stopped", slog.String("error", sErr.Error()))
		}
	}()

	return &TargetContactServer{
		socketPath: clean,
		server:     srv,
		listener:   ln,
	}, nil
}

// Close shuts down the Unix socket listener and removes the socket file idempotently.
func (s *TargetContactServer) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if s.server != nil {
			closeErr = s.server.Shutdown(ctx)
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
		_ = os.Remove(s.socketPath)
	})
	return closeErr
}

func verifyHMACSHA256Hex(secret, body []byte, hexSig string) bool {
	got, err := hex.DecodeString(strings.TrimSpace(hexSig))
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}
