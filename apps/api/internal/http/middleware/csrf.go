// Package middleware implements authentication and CSRF defense middlewares
// for the SENTRIQ Control Plane HTTP router.
package middleware

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
)

// RequireCSRFOrigin protects state-mutating HTTP requests (POST, PUT, PATCH, DELETE)
// against Cross-Site Request Forgery by validating Origin/Referer headers against
// allowedOrigins and the server's own origin. Cookie-bearing state-changing
// requests without either Origin or Referer are rejected.
func RequireCSRFOrigin(allowedOrigins []string, secureOnly bool) func(http.Handler) http.Handler {
	allowSet := buildOriginAllowSet(allowedOrigins)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isSafeMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}

			origins := r.Header.Values("Origin")
			if len(origins) > 1 {
				httpx.WriteError(w, r, http.StatusForbidden, "CSRF_ORIGIN_MISMATCH", "Multiple Origin headers on state-changing request denied", nil)
				return
			}
			originHdr := ""
			if len(origins) == 1 {
				originHdr = strings.TrimSpace(origins[0])
			}
			refererHdr := strings.TrimSpace(r.Header.Get("Referer"))

			if originHdr != "" {
				normOrigin, ok := canonicalOrigin(originHdr)
				if !ok || !isOriginPermitted(normOrigin, allowSet, r, secureOnly) {
					httpx.WriteError(w, r, http.StatusForbidden, "CSRF_ORIGIN_MISMATCH", "Cross-origin state-changing request denied", nil)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			if refererHdr != "" {
				normRefOrigin, ok := originFromReferer(refererHdr)
				if !ok || !isOriginPermitted(normRefOrigin, allowSet, r, secureOnly) {
					httpx.WriteError(w, r, http.StatusForbidden, "CSRF_ORIGIN_MISMATCH", "Cross-origin Referer on state-changing request denied", nil)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			if hasSessionCookies(r) {
				httpx.WriteError(w, r, http.StatusForbidden, "CSRF_ORIGIN_REQUIRED", "Origin or Referer header is required for cookie-authenticated state-changing requests", nil)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireWebSocketOrigin protects WebSocket upgrade requests against Cross-Site
// WebSocket Hijacking (CSWSH) before protocol upgrade. Cookie-authenticated upgrades
// must supply a single valid, permitted Origin header; Bearer-authenticated upgrades
// without cookies are allowed when Origin is absent, but any supplied Origin must
// strictly pass allowlist/same-origin validation.
func RequireWebSocketOrigin(allowedOrigins []string, secureOnly bool) func(http.Handler) http.Handler {
	allowSet := buildOriginAllowSet(allowedOrigins)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if code, msg, ok := validateWebSocketOrigin(r, allowSet, secureOnly); !ok {
				httpx.WriteError(w, r, http.StatusForbidden, code, msg, nil)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func validateWebSocketOrigin(r *http.Request, allowSet map[string]struct{}, secureOnly bool) (string, string, bool) {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return "CSRF_ORIGIN_MISMATCH", "Multiple Origin headers on WebSocket connection denied", false
	}
	originHdr := ""
	if len(origins) == 1 {
		originHdr = strings.TrimSpace(origins[0])
	}

	if originHdr != "" {
		normOrigin, ok := canonicalOrigin(originHdr)
		if !ok || !isOriginPermitted(normOrigin, allowSet, r, secureOnly) {
			return "CSRF_ORIGIN_MISMATCH", "Cross-origin WebSocket connection denied", false
		}
		return "", "", true
	}

	if hasSessionCookies(r) {
		return "CSRF_ORIGIN_REQUIRED", "Origin header is required for cookie-authenticated WebSocket connections", false
	}
	return "", "", true
}

func buildOriginAllowSet(allowedOrigins []string) map[string]struct{} {
	allowSet := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		if norm, ok := canonicalOrigin(strings.TrimSpace(raw)); ok {
			allowSet[norm] = struct{}{}
		}
	}
	return allowSet
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func hasSessionCookies(r *http.Request) bool {
	if c, err := r.Cookie(httpx.AccessTokenCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return true
	}
	if c, err := r.Cookie(httpx.RefreshTokenCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return true
	}
	return false
}

func isOriginPermitted(candidate string, allowSet map[string]struct{}, r *http.Request, secureOnly bool) bool {
	if _, ok := allowSet[candidate]; ok {
		return true
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if host == "" {
		return false
	}
	if secureOnly || r.TLS != nil {
		return candidate == "https://"+host
	}
	return candidate == "http://"+host || candidate == "https://"+host
}

func canonicalOrigin(raw string) (string, bool) {
	if raw == "" || strings.EqualFold(raw, "null") || raw == "*" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	if strings.Contains(u.Host, "*") || strings.ContainsAny(u.Host, " \t\r\n") {
		return "", false
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), true
}

func originFromReferer(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), true
}
