package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
)

const (
	defaultDialTimeout    = 5 * time.Second
	defaultRequestTimeout = 30 * time.Second
	defaultMaxRedirects   = 5
	defaultSNIReadTimeout = 5 * time.Second
)

// ContactNotification carries non-sensitive target contact metadata sent synchronously
// to the Control Plane over a dedicated Unix socket before forwarding the first byte.
type ContactNotification struct {
	ExecutionID string `json:"execution_id"`
	DestHost    string `json:"dest_host"`
	DestIP      string `json:"dest_ip"`
	DestPort    uint16 `json:"dest_port"`
	Protocol    string `json:"protocol"`
}

// TargetContactNotifier updates execution_jobs.target_contacted atomically via Control Plane.
type TargetContactNotifier interface {
	NotifyTargetContacted(ctx context.Context, note ContactNotification) error
}

// Config configures the Controlled Egress Proxy HTTP/CONNECT server.
type Config struct {
	Store           *lease.Store
	Resolver        ssrf.Resolver
	Notifier        TargetContactNotifier
	Audit           AuditSink
	DialTimeout     time.Duration
	RequestTimeout  time.Duration
	SNIReadTimeout  time.Duration
	MaxRedirects    int
	DisableSNICheck bool
	DialRawForTest  func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
}

// Server implements http.Handler as a strictly authenticated, fail-closed egress proxy.
// Standard HTTP forward requests enforce full URL/method/path/redirect rules; HTTPS uses
// standard CONNECT tunneling without TLS MITM while enforcing host, port, IP pinning, and TLS SNI.
type Server struct {
	store          *lease.Store
	resolver       ssrf.Resolver
	notifier       TargetContactNotifier
	audit          AuditSink
	dialTimeout    time.Duration
	requestTimeout time.Duration
	sniReadTimeout time.Duration
	maxRedirects   int
	verifySNI      bool
	dialRawForTest func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
}

// NewServer constructs a fail-closed Controlled Egress Proxy Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("proxy: lease store is required")
	}
	if cfg.Notifier == nil {
		return nil, errors.New("proxy: target contact notifier is required")
	}
	if cfg.Resolver == nil {
		cfg.Resolver = ssrf.StdResolver{}
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	if cfg.SNIReadTimeout <= 0 {
		cfg.SNIReadTimeout = defaultSNIReadTimeout
	}
	if cfg.MaxRedirects <= 0 {
		cfg.MaxRedirects = defaultMaxRedirects
	}
	return &Server{
		store:          cfg.Store,
		resolver:       cfg.Resolver,
		notifier:       cfg.Notifier,
		audit:          cfg.Audit,
		dialTimeout:    cfg.DialTimeout,
		requestTimeout: cfg.RequestTimeout,
		sniReadTimeout: cfg.SNIReadTimeout,
		maxRedirects:   cfg.MaxRedirects,
		verifySNI:      !cfg.DisableSNICheck,
		dialRawForTest: cfg.DialRawForTest,
	}, nil
}

// ServeHTTP dispatches proxy requests while rejecting non-proxy direct origin requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	started := s.store.Now()
	ev := AuditEvent{
		Timestamp: started.Format(time.RFC3339Nano),
		Protocol:  "http",
		Method:    r.Method,
		Decision:  "DENY",
	}
	if r.URL != nil {
		ev.SanitizedPath = r.URL.Path
	}

	// Refuse direct relative origin requests so proxy never operates as an open web server.
	if r.URL == nil || !r.URL.IsAbs() || strings.TrimSpace(r.URL.Host) == "" {
		ev.ReasonCode = "NOT_A_PROXY_REQUEST"
		ev.StatusCode = http.StatusForbidden
		s.emitAudit(ev, started)
		writeProxyError(w, http.StatusForbidden, "direct requests without absolute proxy target URI are prohibited")
		return
	}

	entry, ok := s.authenticateRequest(w, r, &ev, started)
	if !ok {
		return
	}
	stripProxyHeaders(r.Header)

	canon, err := s.store.CheckHTTPRequest(entry, r.Method, r.URL)
	if err != nil {
		status := http.StatusForbidden
		reason := "SCOPE_FORBIDDEN"
		if errors.Is(err, lease.ErrRateLimited) {
			status = http.StatusTooManyRequests
			reason = "RATE_LIMITED"
		} else if errors.Is(err, lease.ErrUnauthorized) {
			status = http.StatusProxyAuthRequired
			reason = "LEASE_INVALID"
		}
		ev.ReasonCode = reason
		ev.StatusCode = status
		ev.TargetContacted = entry.IsContacted()
		s.emitAudit(ev, started)
		if status == http.StatusProxyAuthRequired {
			w.Header().Set("Proxy-Authenticate", `Basic realm="SENTRIQ-Egress-Proxy"`)
		}
		writeProxyError(w, status, err.Error())
		return
	}
	ev.DestHost = canon.Host
	ev.DestPort = canon.Port

	dialCtx, cancelDial := context.WithTimeout(r.Context(), s.requestTimeout)
	defer cancelDial()

	targetAddr := net.JoinHostPort(canon.Host, strconv.FormatUint(uint64(canon.Port), 10))
	conn, pinnedIP, port, dialErr := ssrf.DialPinned(dialCtx, s.pinnedDialConfig(entry), "tcp", targetAddr)
	if dialErr != nil {
		status, reason := classifyDialError(dialErr)
		ev.Decision = "DENY"
		if status >= 500 {
			ev.Decision = "ERROR"
		}
		ev.ReasonCode = reason
		ev.StatusCode = status
		ev.TargetContacted = entry.IsContacted()
		s.emitAudit(ev, started)
		writeProxyError(w, status, dialErr.Error())
		return
	}
	ev.ResolvedIP = pinnedIP.String()
	ev.DestPort = port

	// Dial succeeded: synchronously record target_contacted=true BEFORE sending a single request byte.
	if err := entry.EnsureContacted(dialCtx, func(cctx context.Context) error {
		return s.notifier.NotifyTargetContacted(cctx, ContactNotification{
			ExecutionID: entry.ExecutionID,
			DestHost:    canon.Host,
			DestIP:      pinnedIP.String(),
			DestPort:    port,
			Protocol:    "http",
		})
	}); err != nil {
		_ = conn.Close()
		ev.Decision = "ERROR"
		ev.ReasonCode = "TARGET_CONTACT_CALLBACK_FAILED"
		ev.StatusCode = http.StatusServiceUnavailable
		ev.TargetContacted = entry.IsContacted()
		s.emitAudit(ev, started)
		writeProxyError(w, http.StatusServiceUnavailable, "failed to record target_contacted before forwarding request")
		return
	}
	ev.TargetContacted = true

	// Build single-use transport bound exclusively to the already-pinned & verified net.Conn.
	var connUsedOnce sync.Once
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			var out net.Conn
			connUsedOnce.Do(func() {
				out = conn
			})
			if out == nil {
				return nil, errors.New("proxy: single pinned connection already consumed")
			}
			return out, nil
		},
		ResponseHeaderTimeout: s.requestTimeout,
	}
	defer tr.CloseIdleConnections()

	outReq := r.Clone(dialCtx)
	outReq.RequestURI = ""
	outReq.URL, _ = url.Parse(canon.CanonicalURL)
	outReq.Host = canonicalHostHeader(canon)
	stripProxyHeaders(outReq.Header)

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		_ = conn.Close()
		ev.Decision = "ERROR"
		ev.ReasonCode = "UPSTREAM_ROUNDTRIP_FAILED"
		ev.StatusCode = http.StatusBadGateway
		s.emitAudit(ev, started)
		writeProxyError(w, http.StatusBadGateway, "upstream HTTP request failed")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Validate 3xx redirects before returning Location to the worker so workers cannot
	// follow unsafe redirects to forbidden hosts, metadata endpoints, or excluded paths.
	if isRedirectStatus(resp.StatusCode) {
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
			if redirErr := s.validateRedirectLocation(dialCtx, entry, outReq.URL, canon.Scheme, loc); redirErr != nil {
				ev.Decision = "DENY"
				ev.ReasonCode = "REDIRECT_BLOCKED"
				ev.StatusCode = http.StatusForbidden
				s.emitAudit(ev, started)
				writeProxyError(w, http.StatusForbidden, redirErr.Error())
				return
			}
		}
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	written, _ := io.Copy(w, resp.Body)

	ev.Decision = "ALLOW"
	ev.ReasonCode = "ALLOWED"
	ev.StatusCode = resp.StatusCode
	ev.BytesSent = written
	s.emitAudit(ev, started)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	started := s.store.Now()
	authority := r.Host
	if authority == "" && r.URL != nil {
		authority = r.URL.Host
	}
	ev := AuditEvent{
		Timestamp: started.Format(time.RFC3339Nano),
		Protocol:  "https_connect",
		Method:    http.MethodConnect,
		DestHost:  authority,
		Decision:  "DENY",
	}

	entry, ok := s.authenticateRequest(w, r, &ev, started)
	if !ok {
		return
	}

	host, port, err := s.store.CheckConnectRequest(entry, authority)
	if err != nil {
		status := http.StatusForbidden
		reason := "SCOPE_FORBIDDEN"
		if errors.Is(err, lease.ErrRateLimited) {
			status = http.StatusTooManyRequests
			reason = "RATE_LIMITED"
		} else if errors.Is(err, lease.ErrUnauthorized) {
			status = http.StatusProxyAuthRequired
			reason = "LEASE_INVALID"
		}
		ev.ReasonCode = reason
		ev.StatusCode = status
		ev.TargetContacted = entry.IsContacted()
		s.emitAudit(ev, started)
		if status == http.StatusProxyAuthRequired {
			w.Header().Set("Proxy-Authenticate", `Basic realm="SENTRIQ-Egress-Proxy"`)
		}
		writeProxyError(w, status, err.Error())
		return
	}
	ev.DestHost = host
	ev.DestPort = port

	dialCtx, cancelDial := context.WithTimeout(r.Context(), s.dialTimeout)
	defer cancelDial()

	targetAddr := net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
	targetConn, pinnedIP, dialedPort, dialErr := ssrf.DialPinned(dialCtx, s.pinnedDialConfig(entry), "tcp", targetAddr)
	if dialErr != nil {
		status, reason := classifyDialError(dialErr)
		ev.Decision = "DENY"
		if status >= 500 {
			ev.Decision = "ERROR"
		}
		ev.ReasonCode = reason
		ev.StatusCode = status
		ev.TargetContacted = entry.IsContacted()
		s.emitAudit(ev, started)
		writeProxyError(w, status, dialErr.Error())
		return
	}
	ev.ResolvedIP = pinnedIP.String()
	ev.DestPort = dialedPort

	// Dial succeeded: synchronously record target_contacted=true BEFORE sending 200 Connection Established
	// or forwarding any byte to the target socket.
	if err := entry.EnsureContacted(dialCtx, func(cctx context.Context) error {
		return s.notifier.NotifyTargetContacted(cctx, ContactNotification{
			ExecutionID: entry.ExecutionID,
			DestHost:    host,
			DestIP:      pinnedIP.String(),
			DestPort:    dialedPort,
			Protocol:    "https_connect",
		})
	}); err != nil {
		_ = targetConn.Close()
		ev.Decision = "ERROR"
		ev.ReasonCode = "TARGET_CONTACT_CALLBACK_FAILED"
		ev.StatusCode = http.StatusServiceUnavailable
		ev.TargetContacted = entry.IsContacted()
		s.emitAudit(ev, started)
		writeProxyError(w, http.StatusServiceUnavailable, "failed to record target_contacted before establishing CONNECT tunnel")
		return
	}
	ev.TargetContacted = true

	hijacker, isHijacker := w.(http.Hijacker)
	if !isHijacker {
		_ = targetConn.Close()
		ev.Decision = "ERROR"
		ev.ReasonCode = "HIJACK_UNSUPPORTED"
		ev.StatusCode = http.StatusInternalServerError
		s.emitAudit(ev, started)
		writeProxyError(w, http.StatusInternalServerError, "HTTP hijacking unsupported")
		return
	}

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		_ = targetConn.Close()
		ev.Decision = "ERROR"
		ev.ReasonCode = "HIJACK_FAILED"
		ev.StatusCode = http.StatusInternalServerError
		s.emitAudit(ev, started)
		return
	}

	// Send 200 Connection Established so client emits TLS ClientHello.
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = targetConn.Close()
		ev.Decision = "ERROR"
		ev.ReasonCode = "CONNECT_ACK_WRITE_FAILED"
		ev.StatusCode = http.StatusBadGateway
		s.emitAudit(ev, started)
		return
	}

	var clientReader io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 { //nolint:staticcheck // bufio.ReadWriter embeds both Reader.Buffered and Writer.Buffered
		buffered, _ := clientBuf.Peek(clientBuf.Reader.Buffered()) //nolint:staticcheck // bufio.ReadWriter embeds both Reader.Buffered and Writer.Buffered
		_, _ = clientBuf.Discard(len(buffered))
		clientReader = io.MultiReader(bytes.NewReader(buffered), clientConn)
	}

	var initialHello []byte
	if s.verifySNI {
		helloBytes, _, sniErr := readAndValidateClientHello(clientReader, clientConn.SetReadDeadline, s.sniReadTimeout, host, entry.IsPrivateLab)
		if sniErr != nil {
			_ = clientConn.Close()
			_ = targetConn.Close()
			ev.Decision = "DENY"
			ev.ReasonCode = "TLS_SNI_REJECTED"
			ev.StatusCode = http.StatusForbidden
			s.emitAudit(ev, started)
			return
		}
		initialHello = helloBytes
	}

	if len(initialHello) > 0 {
		if _, err := targetConn.Write(initialHello); err != nil {
			_ = clientConn.Close()
			_ = targetConn.Close()
			ev.Decision = "ERROR"
			ev.ReasonCode = "UPSTREAM_WRITE_FAILED"
			ev.StatusCode = http.StatusBadGateway
			s.emitAudit(ev, started)
			return
		}
	}

	var wg sync.WaitGroup
	var upBytes, downBytes int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(targetConn, clientReader)
		upBytes = n
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, targetConn)
		downBytes = n
		if cc, ok := clientConn.(*net.TCPConn); ok {
			_ = cc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = clientConn.Close()
	_ = targetConn.Close()

	ev.Decision = "ALLOW"
	ev.ReasonCode = "ALLOWED"
	ev.StatusCode = http.StatusOK
	ev.BytesSent = int64(len(initialHello)) + upBytes + downBytes
	s.emitAudit(ev, started)
}

func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request, ev *AuditEvent, started time.Time) (*lease.Entry, bool) {
	execID, token, ok := lease.ParseProxyAuthorization(r.Header.Get("Proxy-Authorization"))
	if !ok {
		ev.ReasonCode = "MISSING_OR_MALFORMED_PROXY_AUTH"
		ev.StatusCode = http.StatusProxyAuthRequired
		s.emitAudit(*ev, started)
		w.Header().Set("Proxy-Authenticate", `Basic realm="SENTRIQ-Egress-Proxy"`)
		writeProxyError(w, http.StatusProxyAuthRequired, "proxy authentication required")
		return nil, false
	}
	ev.ExecutionID = execID
	entry, err := s.store.Authenticate(execID, token)
	if err != nil {
		ev.ReasonCode = "INVALID_PROXY_CREDENTIALS"
		ev.StatusCode = http.StatusProxyAuthRequired
		s.emitAudit(*ev, started)
		w.Header().Set("Proxy-Authenticate", `Basic realm="SENTRIQ-Egress-Proxy"`)
		writeProxyError(w, http.StatusProxyAuthRequired, "invalid, revoked, or expired proxy lease")
		return nil, false
	}
	return entry, true
}

func (s *Server) pinnedDialConfig(entry *lease.Entry) ssrf.PinnedDialConfig {
	return ssrf.PinnedDialConfig{
		Policy:          s.store.Policy(),
		Resolver:        s.resolver,
		IsPrivateLab:    entry.IsPrivateLab,
		LabEndpoints:    entry.PrivateLabEndpoints,
		ExactPrivateLab: true,
		DialTimeout:     s.dialTimeout,
		DialRawForTest:  s.dialRawForTest,
	}
}

func (s *Server) validateRedirectLocation(
	ctx context.Context,
	entry *lease.Entry,
	baseURL *url.URL,
	initialScheme string,
	rawLoc string,
) error {
	rel, err := url.Parse(rawLoc)
	if err != nil {
		return fmt.Errorf("invalid redirect Location URI")
	}
	resolved := baseURL.ResolveReference(rel)
	canon, err := ssrf.ValidateRedirectHop(
		ctx,
		initialScheme,
		resolved.String(),
		1,
		s.maxRedirects,
		s.store.Policy(),
		s.resolver,
		entry.IsPrivateLab,
		entry.PrivateLabEndpoints,
	)
	if err != nil {
		return err
	}
	if !entry.IsHostPortAllowed(canon.Host, canon.Port, canon.Scheme) {
		return fmt.Errorf("redirect target %s:%d outside approved allowed_hosts", canon.Host, canon.Port)
	}
	if err := entry.CheckPath(resolved.Path, resolved.RawPath); err != nil {
		return err
	}
	return nil
}

func (s *Server) emitAudit(ev AuditEvent, started time.Time) {
	if s.audit == nil {
		return
	}
	ev.LatencyMS = s.store.Now().Sub(started).Milliseconds()
	if ev.LatencyMS < 0 {
		ev.LatencyMS = 0
	}
	s.audit.Record(ev)
}

func stripProxyHeaders(h http.Header) {
	for _, k := range []string{
		"Proxy-Authorization",
		"Proxy-Authenticate",
		"Proxy-Connection",
		"Connection",
		"Keep-Alive",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(k)
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Proxy-Authenticate") ||
			strings.EqualFold(k, "Proxy-Connection") ||
			strings.EqualFold(k, "Connection") ||
			strings.EqualFold(k, "Keep-Alive") ||
			strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func canonicalHostHeader(canon ssrf.CanonicalTarget) string {
	var portStr string
	if canon.HasExplicitPort {
		portStr = strconv.FormatUint(uint64(canon.Port), 10)
	}
	return ssrf.FormatCanonicalAuthority(canon.Host, portStr, canon.HasExplicitPort, canon.IsIPLiteral)
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

func classifyDialError(err error) (int, string) {
	var polErr *ssrf.PolicyError
	if errors.As(err, &polErr) {
		switch polErr.Kind {
		case ssrf.KindForbiddenIP, ssrf.KindForbiddenPort, ssrf.KindPrivateLabPolicy,
			ssrf.KindInvalidHostname, ssrf.KindInvalidURL, ssrf.KindUnsupportedScheme, ssrf.KindRedirectBlocked:
			return http.StatusForbidden, polErr.ReasonCode
		case ssrf.KindTimeout:
			return http.StatusGatewayTimeout, polErr.ReasonCode
		case ssrf.KindDNSResolution:
			return http.StatusBadGateway, polErr.ReasonCode
		default:
			return http.StatusBadGateway, polErr.ReasonCode
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout, "DIAL_TIMEOUT"
	}
	return http.StatusBadGateway, "DIAL_FAILED"
}

func writeProxyError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Sentriq-Proxy-Decision", strconv.Itoa(status))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg) //nolint:gosec // explicit text/plain + nosniff proxy status message
}

var _ netip.Addr
