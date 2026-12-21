package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/proxy"
)

func TestUnixSocketAdminAndTargetContactNotifier(t *testing.T) {
	pol, err := ssrf.NewIPPolicy(ssrf.DefaultLabSubnetCIDR, ssrf.DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	store := lease.NewStore(pol, nil)
	adminHandler, err := NewAdminHandler(store, "admin-secret-token-123")
	if err != nil {
		t.Fatalf("NewAdminHandler: %v", err)
	}

	// Keep socket directory paths short to satisfy Unix sockaddr_un 108-byte limit.
	sockDir, err := os.MkdirTemp("", "sentriq-sock-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	adminSock := filepath.Join(sockDir, "admin.sock")
	contactSock := filepath.Join(sockDir, "contact.sock")

	adminLn, err := net.Listen("unix", adminSock)
	if err != nil {
		t.Fatalf("listen admin.sock: %v", err)
	}
	defer func() { _ = adminLn.Close() }()
	adminSrv := &http.Server{Handler: adminHandler.Routes(), ReadHeaderTimeout: 3 * time.Second}
	go func() { _ = adminSrv.Serve(adminLn) }()
	defer func() { _ = adminSrv.Close() }()

	// Control Plane receiver over contact.sock verifying HMAC and recording target_contacted.
	hmacSecret := "control-plane-proxy-hmac-secret"
	var mu sync.Mutex
	var received []proxy.ContactNotification
	var rejectNext bool

	contactLn, err := net.Listen("unix", contactSock)
	if err != nil {
		t.Fatalf("listen contact.sock: %v", err)
	}
	defer func() { _ = contactLn.Close() }()
	contactSrv := &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != DefaultContactPath || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			if !VerifyPayload([]byte(hmacSecret), body, r.Header.Get(HeaderProxySignature)) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if rejectNext {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var n proxy.ContactNotification
			if err := json.Unmarshal(body, &n); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			received = append(received, n)
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = contactSrv.Serve(contactLn) }()
	defer func() { _ = contactSrv.Close() }()

	// 1. Test Unix-socket Admin API auth, registration, secret omission, and revocation.
	adminCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", adminSock)
			},
		},
	}

	execID := "88888888-8888-4888-8888-888888888888"
	regBody, _ := json.Marshal(lease.RegisterRequest{
		ExecutionID:    execID,
		Token:          "ephemeral-proxy-token-secret-xyz",
		AllowedHosts:   []string{"example.com"},
		IncludePaths:   []string{"/*"},
		AllowedMethods: []string{"GET"},
	})

	// Unauthorized admin request rejected.
	reqUnauth, _ := http.NewRequest(http.MethodPost, "http://unix/v1/leases", bytes.NewReader(regBody))
	rUnauth, err := adminCli.Do(reqUnauth)
	if err != nil || rUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on admin without bearer token, got %v err=%v", rUnauth, err)
	}
	_ = rUnauth.Body.Close()

	// Authorized admin registration succeeds without echoing token!
	reqAuth, _ := http.NewRequest(http.MethodPost, "http://unix/v1/leases", bytes.NewReader(regBody))
	reqAuth.Header.Set("Authorization", "Bearer admin-secret-token-123")
	rAuth, err := adminCli.Do(reqAuth)
	if err != nil || rAuth.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on admin lease registration, got %v err=%v", rAuth, err)
	}
	respBytes, _ := io.ReadAll(rAuth.Body)
	_ = rAuth.Body.Close()
	if bytes.Contains(respBytes, []byte("ephemeral-proxy-token-secret-xyz")) {
		t.Fatal("admin API leaked plaintext proxy token in response")
	}

	// 2. Test UnixSocketContactNotifier valid + fail-closed failure.
	notifier, err := NewUnixSocketContactNotifier(contactSock, hmacSecret, 2*time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketContactNotifier: %v", err)
	}
	note := proxy.ContactNotification{
		ExecutionID: execID,
		DestHost:    "example.com",
		DestIP:      "93.184.216.34",
		DestPort:    443,
		Protocol:    "https_connect",
	}
	if err := notifier.NotifyTargetContacted(context.Background(), note); err != nil {
		t.Fatalf("NotifyTargetContacted valid failed: %v", err)
	}

	mu.Lock()
	if len(received) != 1 || received[0].ExecutionID != execID {
		t.Fatalf("unexpected received notes: %+v", received)
	}
	rejectNext = true
	mu.Unlock()

	if err := notifier.NotifyTargetContacted(context.Background(), note); err == nil {
		t.Fatal("expected fail-closed error when Control Plane returns 500")
	}

	// Revoke via DELETE.
	reqDel, _ := http.NewRequest(http.MethodDelete, "http://unix/v1/leases/"+execID, nil)
	reqDel.Header.Set("Authorization", "Bearer admin-secret-token-123")
	rDel, err := adminCli.Do(reqDel)
	if err != nil || rDel.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on lease revoke, got %v err=%v", rDel, err)
	}
	_ = rDel.Body.Close()
}
