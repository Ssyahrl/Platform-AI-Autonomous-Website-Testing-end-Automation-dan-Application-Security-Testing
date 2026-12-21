package middleware_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
)

func TestRequireWebSocketOrigin(t *testing.T) {
	t.Parallel()

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	allowed := []string{
		"http://app.sentriq.local:5173",
		"*", // wildcard in config must never grant wildcard allow
	}

	newCookie := func() *http.Cookie {
		return &http.Cookie{
			Name:     httpx.AccessTokenCookieName,
			Value:    "jwt-token",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		}
	}

	cases := []struct {
		name       string
		secureOnly bool
		setupReq   func(*http.Request)
		wantStatus int
		wantCode   string
	}{
		{
			name: "cookie_missing_origin_rejected",
			setupReq: func(r *http.Request) {
				r.AddCookie(newCookie())
				r.Header.Set("Referer", "http://app.sentriq.local:5173/dashboard")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_REQUIRED",
		},
		{
			name: "cookie_cross_origin_rejected",
			setupReq: func(r *http.Request) {
				r.AddCookie(newCookie())
				r.Header.Set("Origin", "https://evil.attacker.example")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_MISMATCH",
		},
		{
			name: "cookie_null_origin_rejected",
			setupReq: func(r *http.Request) {
				r.AddCookie(newCookie())
				r.Header.Set("Origin", "null")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_MISMATCH",
		},
		{
			name: "cookie_wildcard_origin_rejected",
			setupReq: func(r *http.Request) {
				r.AddCookie(newCookie())
				r.Header.Set("Origin", "*")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_MISMATCH",
		},
		{
			name: "cookie_multiple_origin_headers_rejected",
			setupReq: func(r *http.Request) {
				r.AddCookie(newCookie())
				r.Header.Add("Origin", "http://app.sentriq.local:5173")
				r.Header.Add("Origin", "https://evil.attacker.example")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_MISMATCH",
		},
		{
			name: "cookie_allowlisted_origin_accepted",
			setupReq: func(r *http.Request) {
				r.AddCookie(newCookie())
				r.Header.Set("Origin", "http://app.sentriq.local:5173")
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "cookie_same_origin_accepted_non_secure",
			setupReq: func(r *http.Request) {
				r.Host = "api.sentriq.local:8090"
				r.AddCookie(newCookie())
				r.Header.Set("Origin", "http://api.sentriq.local:8090")
			},
			wantStatus: http.StatusOK,
		},
		{
			name:       "cookie_http_same_origin_rejected_when_secure_only",
			secureOnly: true,
			setupReq: func(r *http.Request) {
				r.Host = "api.sentriq.local:8090"
				r.AddCookie(newCookie())
				r.Header.Set("Origin", "http://api.sentriq.local:8090")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_MISMATCH",
		},
		{
			name: "bearer_without_cookies_or_origin_accepted",
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer cli-jwt-token")
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "bearer_with_cross_origin_rejected",
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer cli-jwt-token")
				r.Header.Set("Origin", "https://evil.attacker.example")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "CSRF_ORIGIN_MISMATCH",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mw := middleware.RequireWebSocketOrigin(allowed, tc.secureOnly)(okHandler)
			req := httptest.NewRequest(http.MethodGet, "http://api.sentriq.local:8090/api/v1/executions/123/live", nil)
			tc.setupReq(req)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantCode != "" {
				var errBody struct {
					Error struct {
						Code string `json:"code"`
					} `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
					t.Fatalf("decode error JSON: %v (body=%s)", err, rec.Body.String())
				}
				if errBody.Error.Code != tc.wantCode {
					t.Fatalf("error.code = %q, want %q", errBody.Error.Code, tc.wantCode)
				}
			}
		})
	}
}
