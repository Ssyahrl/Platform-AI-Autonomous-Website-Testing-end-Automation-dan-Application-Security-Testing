// Package httpx provides shared JSON decoding, OpenAPI error envelope responses,
// and HttpOnly authentication cookie helpers for SENTRIQ HTTP packages.
package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/auth"
)

const (
	// MaxJSONBodyBytes is the hard 1 MiB request payload limit for JSON API endpoints.
	MaxJSONBodyBytes int64 = 1 << 20

	// AccessTokenCookieName matches OpenAPI securitySchemes.cookieAuth.name.
	AccessTokenCookieName = "sentriq_access_token"
	// RefreshTokenCookieName matches OpenAPI securitySchemes.refreshCookieAuth.name.
	RefreshTokenCookieName = "sentriq_refresh_token"

	accessCookiePath  = "/"
	refreshCookiePath = "/api/v1/auth"
)

// ErrorDetail matches the OpenAPI 3.1 ErrorResponse schema in sentriq-v1.yaml.
type ErrorDetail struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Details   map[string]any `json:"details,omitempty"`
	RequestID string         `json:"request_id"`
}

// ErrorResponse wraps ErrorDetail in the standard SENTRIQ error envelope.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

// WriteJSON serializes v as application/json with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"failed to encode response","request_id":""}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// WriteError writes a structured OpenAPI ErrorResponse envelope including the Chi request_id.
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string, details map[string]any) {
	WriteJSON(w, status, ErrorResponse{
		Error: ErrorDetail{
			Code:      code,
			Message:   message,
			Details:   details,
			RequestID: chimw.GetReqID(r.Context()),
		},
	})
}

// DecodeStrictJSON enforces a 1 MiB body limit, rejects unknown JSON fields
// (OpenAPI additionalProperties: false), and rejects trailing data after the root JSON object.
func DecodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) (int, string, string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Request body exceeds maximum allowed size of 1 MiB", false
		}
		return http.StatusBadRequest, "VALIDATION_FAILED", "Malformed or invalid JSON request body", false
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Request body exceeds maximum allowed size of 1 MiB", false
		}
		return http.StatusBadRequest, "VALIDATION_FAILED", "Request body must contain a single JSON object", false
	}

	return 0, "", "", true
}

// SetSessionCookies sets the HttpOnly access JWT (15m) and rotating opaque
// refresh token (7d) cookies with SameSite=Lax and Secure controlled by secureCookie.
func SetSessionCookies(w http.ResponseWriter, accessToken, refreshToken string, secureCookie bool) {
	// #nosec G124 -- HttpOnly=true and SameSite=Lax are fixed; Secure is enforced true in production by config.Validate.
	http.SetCookie(w, &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    accessToken,
		Path:     accessCookiePath,
		MaxAge:   auth.AccessTokenTTLSeconds,
		HttpOnly: true,
		Secure:   secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	// #nosec G124 -- HttpOnly=true and SameSite=Lax are fixed; Secure is enforced true in production by config.Validate.
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    refreshToken,
		Path:     refreshCookiePath,
		MaxAge:   int(auth.RefreshTokenTTL.Seconds()),
		HttpOnly: true,
		Secure:   secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookies expires both authentication cookies immediately.
func ClearSessionCookies(w http.ResponseWriter, secureCookie bool) {
	expired := time.Unix(0, 0).UTC()
	// #nosec G124 -- Cookie deletion mirrors session cookie attributes; Secure is enforced true in production.
	http.SetCookie(w, &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    "",
		Path:     accessCookiePath,
		MaxAge:   -1,
		Expires:  expired,
		HttpOnly: true,
		Secure:   secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	// #nosec G124 -- Cookie deletion mirrors session cookie attributes; Secure is enforced true in production.
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    "",
		Path:     refreshCookiePath,
		MaxAge:   -1,
		Expires:  expired,
		HttpOnly: true,
		Secure:   secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// ExtractClientIP returns a normalized client IP string from r.RemoteAddr, or nil if unparseable.
func ExtractClientIP(r *http.Request) *string {
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return nil
	}
	candidate := raw
	if host, _, err := net.SplitHostPort(raw); err == nil {
		candidate = host
	}
	addr, err := netip.ParseAddr(candidate)
	if err != nil {
		return nil
	}
	canonical := addr.Unmap().String()
	return &canonical
}
