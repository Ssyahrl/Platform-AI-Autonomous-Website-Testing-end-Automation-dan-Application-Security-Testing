// Package control implements the Control Plane <-> Egress Proxy control boundary
// over Unix Domain Sockets without exposing PostgreSQL credentials or host ports to workers.
package control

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
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentriq/sentriq/workers/egress-proxy/internal/proxy"
)

const (
	// HeaderProxySignature carries an optional HMAC-SHA256 authentication tag over the JSON body.
	HeaderProxySignature = "X-Sentriq-Proxy-Signature"
	// DefaultContactPath is the Control Plane internal Unix-socket callback path.
	DefaultContactPath = "/v1/internal/proxy/target-contacted"
)

// UnixSocketContactNotifier notifies the Control Plane synchronously over an isolated Unix domain socket.
type UnixSocketContactNotifier struct {
	client       *http.Client
	socketPath   string
	sharedSecret []byte
	endpointURL  string
}

// NewUnixSocketContactNotifier constructs a fail-closed Unix-socket TargetContactNotifier.
// Every HTTP request is dialed exclusively to socketPath (never via TCP/IP or DNS).
func NewUnixSocketContactNotifier(socketPath string, sharedSecret string, timeout time.Duration) (*UnixSocketContactNotifier, error) {
	clean := filepath.Clean(strings.TrimSpace(socketPath))
	if clean == "" || clean == "." || !filepath.IsAbs(clean) {
		return nil, errors.New("control: Unix socket path must be clean and absolute")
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
	return &UnixSocketContactNotifier{
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
		},
		socketPath:   clean,
		sharedSecret: []byte(sharedSecret),
		endpointURL:  "http://sentriq-control-unix" + DefaultContactPath,
	}, nil
}

// NotifyTargetContacted sends a synchronous target_contacted=true signal over the Unix socket.
// Any transport error or non-2xx status fails closed so no request byte reaches the target.
func (n *UnixSocketContactNotifier) NotifyTargetContacted(ctx context.Context, note proxy.ContactNotification) error {
	if n == nil || n.client == nil {
		return errors.New("control: target contact notifier not initialized")
	}
	body, err := json.Marshal(note)
	if err != nil {
		return fmt.Errorf("control: marshal contact notification: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.endpointURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("control: build contact notification request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if len(n.sharedSecret) > 0 {
		req.Header.Set(HeaderProxySignature, SignPayload(n.sharedSecret, body))
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("control: notify Control Plane over unix socket %s: %w", n.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("control: Control Plane rejected target_contacted callback with HTTP %d", resp.StatusCode)
	}
	return nil
}

// SignPayload returns hex-encoded HMAC-SHA256 over body.
func SignPayload(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyPayload checks HMAC-SHA256 signature in constant time.
func VerifyPayload(secret, body []byte, hexSig string) bool {
	got, err := hex.DecodeString(strings.TrimSpace(hexSig))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}
