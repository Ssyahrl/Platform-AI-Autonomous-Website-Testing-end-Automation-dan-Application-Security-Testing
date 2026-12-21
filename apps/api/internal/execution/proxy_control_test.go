package execution

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type stubContactMarker struct {
	mu       sync.Mutex
	calls    []string
	failNext bool
}

func (m *stubContactMarker) MarkTargetContacted(_ context.Context, jobID string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext {
		return Job{}, errors.New("db unavailable")
	}
	m.calls = append(m.calls, jobID)
	return Job{ID: jobID, TargetContacted: true}, nil
}

func TestTargetContactServerAuthAndExecutionBinding(t *testing.T) {
	t.Parallel()

	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "contact.sock")
	execID := "11111111-1111-4111-8111-111111111111"
	secret := "contact-hmac-secret-test" //nolint:gosec // ephemeral unit test fixture
	marker := &stubContactMarker{}

	srv, err := StartTargetContactServer(sockPath, execID, secret, marker, nil)
	if err != nil {
		t.Fatalf("StartTargetContactServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	st, err := os.Stat(sockPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("contact.sock mode = %v, err=%v (want 0600)", st.Mode().Perm(), err)
	}

	adminClient, err := NewProxyAdminClient(sockPath, "unused-admin", 2*time.Second)
	if err != nil {
		t.Fatalf("NewProxyAdminClient: %v", err)
	}

	send := func(payload ProxyContactNotification, sigOverride string) int {
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, "http://sentriq-proxy-unix"+ProxyContactCallbackPath, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		sig := sigOverride
		if sig == "" {
			mac := hmac.New(sha256.New, []byte(secret))
			_, _ = mac.Write(raw)
			sig = hex.EncodeToString(mac.Sum(nil))
		}
		req.Header.Set(ProxySignatureHeader, sig)
		resp, doErr := adminClient.client.Do(req)
		if doErr != nil {
			t.Fatalf("Do contact callback: %v", doErr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Bad HMAC rejected (401).
	if code := send(ProxyContactNotification{ExecutionID: execID, DestHost: "a.test", DestPort: 80}, "deadbeef"); code != http.StatusUnauthorized {
		t.Fatalf("bad HMAC status = %d, want 401", code)
	}

	// Cross-execution ID rejected (403).
	if code := send(ProxyContactNotification{ExecutionID: "22222222-2222-4222-8222-222222222222", DestHost: "a.test", DestPort: 80}, ""); code != http.StatusForbidden {
		t.Fatalf("cross-execution status = %d, want 403", code)
	}

	// DB failure fails closed (500).
	marker.failNext = true
	if code := send(ProxyContactNotification{ExecutionID: execID, DestHost: "a.test", DestPort: 80}, ""); code != http.StatusInternalServerError {
		t.Fatalf("db failure status = %d, want 500", code)
	}
	marker.failNext = false

	// Valid callback records target_contacted (204).
	if code := send(ProxyContactNotification{ExecutionID: execID, DestHost: "a.test", DestIP: "93.184.216.34", DestPort: 443, Protocol: "https_connect"}, ""); code != http.StatusNoContent {
		t.Fatalf("valid contact status = %d, want 204", code)
	}
	if len(marker.calls) != 1 || marker.calls[0] != execID {
		t.Fatalf("unexpected marker calls: %v", marker.calls)
	}
}
