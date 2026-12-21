// Package proxy implements SENTRIQ's Controlled Egress Proxy HTTP forwarder,
// standard HTTPS CONNECT tunnel with TLS SNI consistency checks, IP-pinned
// dialing, HTTP redirect protection, synchronous target_contacted gating,
// and secret-free structured audit logging.
package proxy

import (
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// AuditEvent captures non-sensitive destination and enforcement telemetry for one proxied request/tunnel.
// Credentials, tokens, Authorization/Proxy-Authorization headers, and query parameters are NEVER recorded.
type AuditEvent struct {
	Timestamp       string `json:"timestamp"`
	ExecutionID     string `json:"execution_id,omitempty"`
	Protocol        string `json:"protocol"` // "http" | "https_connect"
	Method          string `json:"method"`
	DestHost        string `json:"dest_host,omitempty"`
	DestPort        uint16 `json:"dest_port,omitempty"`
	ResolvedIP      string `json:"resolved_ip,omitempty"`
	SanitizedPath   string `json:"sanitized_path,omitempty"`
	Decision        string `json:"decision"` // "ALLOW" | "DENY" | "ERROR"
	ReasonCode      string `json:"reason_code,omitempty"`
	StatusCode      int    `json:"status_code,omitempty"`
	BytesSent       int64  `json:"bytes_sent,omitempty"`
	LatencyMS       int64  `json:"latency_ms"`
	TargetContacted bool   `json:"target_contacted"`
}

// AuditSink records sanitized proxy connection events.
type AuditSink interface {
	Record(ev AuditEvent)
}

// StructuredAuditSink emits JSON lines safely to an io.Writer or slog.Logger.
type StructuredAuditSink struct {
	mu     sync.Mutex
	w      io.Writer
	logger *slog.Logger
}

// NewStructuredAuditSink builds a thread-safe StructuredAuditSink writing JSON events.
func NewStructuredAuditSink(w io.Writer, logger *slog.Logger) *StructuredAuditSink {
	return &StructuredAuditSink{w: w, logger: logger}
}

// Record serializes and emits ev without exposing secrets or query strings.
func (s *StructuredAuditSink) Record(ev AuditEvent) {
	if s == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.SanitizedPath = sanitizePathForAudit(ev.SanitizedPath)

	if s.w != nil {
		line, err := json.Marshal(ev)
		if err == nil {
			s.mu.Lock()
			_, _ = s.w.Write(append(line, '\n'))
			s.mu.Unlock()
		}
	}
	if s.logger != nil {
		s.logger.Info("egress_proxy_event",
			slog.String("execution_id", ev.ExecutionID),
			slog.String("protocol", ev.Protocol),
			slog.String("method", ev.Method),
			slog.String("dest_host", ev.DestHost),
			slog.Int("dest_port", int(ev.DestPort)),
			slog.String("resolved_ip", ev.ResolvedIP),
			slog.String("path", ev.SanitizedPath),
			slog.String("decision", ev.Decision),
			slog.String("reason_code", ev.ReasonCode),
			slog.Int("status_code", ev.StatusCode),
			slog.Int64("bytes_sent", ev.BytesSent),
			slog.Int64("latency_ms", ev.LatencyMS),
			slog.Bool("target_contacted", ev.TargetContacted),
		)
	}
}

func sanitizePathForAudit(rawPath string) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return ""
	}
	if qIdx := strings.IndexAny(trimmed, "?#"); qIdx >= 0 {
		trimmed = trimmed[:qIdx]
	}
	if len(trimmed) > 256 {
		trimmed = trimmed[:256]
	}
	return trimmed
}
