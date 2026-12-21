package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/config"
)

const readHeaderTimeout = 5 * time.Second

// Server wraps net/http.Server with validated timeouts and graceful shutdown.
type Server struct {
	cfg        config.Config
	logger     *slog.Logger
	httpServer *http.Server
}

// NewServer constructs a Control Plane HTTP server without domain dependencies.
func NewServer(cfg config.Config, logger *slog.Logger) *Server {
	return NewServerWithDeps(cfg, logger, Dependencies{})
}

// NewServerWithDeps constructs a Control Plane HTTP server from validated Config and Dependencies.
func NewServerWithDeps(cfg config.Config, logger *slog.Logger, deps Dependencies) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	router := NewRouterWithDeps(cfg, logger, deps)
	return &Server{
		cfg:    cfg,
		logger: logger,
		httpServer: &http.Server{
			Addr:              cfg.Addr(),
			Handler:           router,
			ReadTimeout:       cfg.ReadTimeout,
			ReadHeaderTimeout: readHeaderTimeout,
			WriteTimeout:      cfg.WriteTimeout,
			IdleTimeout:       cfg.IdleTimeout,
		},
	}
}

// Run binds the configured TCP address and serves HTTP until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.httpServer.Addr, err)
	}
	return s.RunWithListener(ctx, ln, nil)
}

// RunWithListener serves HTTP on the supplied listener until ctx is cancelled,
// optionally notifying readyAddr once listening has begun.
func (s *Server) RunWithListener(ctx context.Context, ln net.Listener, readyAddr chan<- string) error {
	serveErr := make(chan error, 1)
	go func() {
		s.logger.Info("http_server_starting", slog.String("addr", ln.Addr().String()))
		if readyAddr != nil {
			readyAddr <- ln.Addr().String()
		}
		err := s.httpServer.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		s.logger.Info("http_server_shutting_down", slog.Duration("timeout", s.cfg.ShutdownTimeout))
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
		defer cancel()

		if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		if err := <-serveErr; err != nil {
			return fmt.Errorf("server exit after shutdown: %w", err)
		}
		s.logger.Info("http_server_stopped")
		return nil
	}
}
