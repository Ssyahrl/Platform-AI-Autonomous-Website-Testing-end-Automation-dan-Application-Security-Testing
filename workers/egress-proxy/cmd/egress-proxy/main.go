// Command egress-proxy runs SENTRIQ's Controlled Egress Proxy service.
// It strictly isolates worker traffic inside sentriq-worker-internal, enforces
// per-execution leases, DNS pinning, net.Dialer.Control CIDR/port validation,
// Authorized Lab Target pinning, and synchronous target_contacted notification
// via Unix Domain Socket without ever receiving PostgreSQL credentials.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/control"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/proxy"
)

const (
	defaultListenAddr    = "172.28.0.2:3128"
	defaultAdminSocket   = "/run/sentriq/proxy/admin.sock"
	defaultContactSocket = "/run/sentriq/proxy/contact.sock"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "egress-proxy error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	// Hard fail-closed guarantee: Controlled Egress Proxy must NEVER receive DB credentials.
	for _, forbiddenEnv := range []string{"SENTRIQ_DB_DSN", "DATABASE_URL", "POSTGRES_PASSWORD", "SENTRIQ_MASTER_KEY"} {
		if strings.TrimSpace(os.Getenv(forbiddenEnv)) != "" {
			return fmt.Errorf("security violation: forbidden credential env %s must never be passed to egress-proxy", forbiddenEnv)
		}
	}

	listenAddr := envOrDefault("SENTRIQ_EGRESS_LISTEN_ADDR", defaultListenAddr)
	if err := validateListenAddr(listenAddr); err != nil {
		return err
	}
	adminSocket := filepath.Clean(envOrDefault("SENTRIQ_EGRESS_ADMIN_SOCKET", defaultAdminSocket))
	contactSocket := filepath.Clean(envOrDefault("SENTRIQ_EGRESS_CONTACT_SOCKET", defaultContactSocket))
	if !filepath.IsAbs(adminSocket) || !filepath.IsAbs(contactSocket) {
		return errors.New("admin and contact Unix sockets must be absolute paths")
	}

	policy, err := ssrf.NewIPPolicy(
		envOrDefault("SENTRIQ_LAB_SUBNET_CIDR", ssrf.DefaultLabSubnetCIDR),
		envOrDefault("SENTRIQ_WORKER_SUBNET_CIDR", ssrf.DefaultWorkerInternalSubnetCIDR),
	)
	if err != nil {
		return fmt.Errorf("init ip policy: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	store := lease.NewStore(policy, nil)

	notifier, err := control.NewUnixSocketContactNotifier(
		contactSocket,
		os.Getenv("SENTRIQ_EGRESS_HMAC_SECRET"),
		3*time.Second,
	)
	if err != nil {
		return fmt.Errorf("init target contact notifier: %w", err)
	}

	auditSink := proxy.NewStructuredAuditSink(nil, logger)
	proxyHandler, err := proxy.NewServer(proxy.Config{
		Store:    store,
		Resolver: ssrf.StdResolver{},
		Notifier: notifier,
		Audit:    auditSink,
	})
	if err != nil {
		return fmt.Errorf("init proxy server: %w", err)
	}

	adminHandler, err := control.NewAdminHandler(store, os.Getenv("SENTRIQ_EGRESS_ADMIN_TOKEN"))
	if err != nil {
		return fmt.Errorf("init admin handler: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(adminSocket), 0o750); err != nil {
		return fmt.Errorf("create admin socket dir: %w", err)
	}
	_ = os.Remove(adminSocket)
	adminLn, err := net.Listen("unix", adminSocket)
	if err != nil {
		return fmt.Errorf("listen admin unix socket %s: %w", adminSocket, err)
	}
	if err := os.Chmod(adminSocket, 0o600); err != nil {
		_ = adminLn.Close()
		return fmt.Errorf("chmod admin unix socket: %w", err)
	}
	defer func() {
		_ = os.Remove(adminSocket)
	}()

	proxyLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = adminLn.Close()
		return fmt.Errorf("listen proxy addr %s: %w", listenAddr, err)
	}

	proxySrv := &http.Server{
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	adminSrv := &http.Server{
		Handler:           adminHandler.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				store.SweepExpired()
			}
		}
	}()

	errCh := make(chan error, 2)
	go func() {
		logger.Info("egress_proxy_listening", slog.String("addr", listenAddr))
		if err := proxySrv.Serve(proxyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy server: %w", err)
		}
	}()
	go func() {
		logger.Info("egress_proxy_admin_listening", slog.String("socket", adminSocket))
		if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
	case srvErr := <-errCh:
		stop()
		return srvErr
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(shutCtx)
	_ = adminSrv.Shutdown(shutCtx)
	return nil
}

func validateListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || strings.TrimSpace(port) == "" {
		return fmt.Errorf("invalid SENTRIQ_EGRESS_LISTEN_ADDR %q", addr)
	}
	h := strings.TrimSpace(host)
	// Reject wildcard 0.0.0.0 / :: by default so proxy never opens on external/lab interfaces.
	if h == "" || h == "0.0.0.0" || h == "::" {
		return fmt.Errorf("security violation: SENTRIQ_EGRESS_LISTEN_ADDR %q must bind explicitly to internal worker interface (e.g. 172.28.0.2:3128)", addr)
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
