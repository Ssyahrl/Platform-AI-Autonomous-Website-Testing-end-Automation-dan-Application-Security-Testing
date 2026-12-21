package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sentriq/sentriq/tests/fixtures/dummy-web-app/internal/app"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	addr := strings.TrimSpace(os.Getenv("DUMMY_APP_ADDR"))
	if addr == "" {
		addr = "0.0.0.0:3000"
	}

	sessionTTL := 30 * time.Minute
	if rawTTL := strings.TrimSpace(os.Getenv("DUMMY_APP_SESSION_TTL_SECONDS")); rawTTL != "" {
		if sec, err := strconv.Atoi(rawTTL); err == nil && sec > 0 {
			sessionTTL = time.Duration(sec) * time.Second
		}
	}

	application := app.New(app.Config{
		Logger:     logger,
		SessionTTL: sessionTTL,
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           application.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("dummy_web_app_starting", slog.String("addr", addr), slog.Duration("session_ttl", sessionTTL))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("dummy_web_app_listen_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("dummy_web_app_shutdown_error", slog.String("error", err.Error()))
	}
	logger.Info("dummy_web_app_stopped")
}
