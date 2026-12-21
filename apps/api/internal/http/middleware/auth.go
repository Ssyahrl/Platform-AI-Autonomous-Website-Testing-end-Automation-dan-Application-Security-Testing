package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

type authUserContextKey struct{}

// WithAuthenticatedUser attaches an authenticated qa_engineer User to ctx.
func WithAuthenticatedUser(ctx context.Context, u user.User) context.Context {
	return context.WithValue(ctx, authUserContextKey{}, u)
}

// AuthenticatedUserFromContext retrieves the authenticated qa_engineer User from ctx.
func AuthenticatedUserFromContext(ctx context.Context) (user.User, bool) {
	u, ok := ctx.Value(authUserContextKey{}).(user.User)
	return u, ok
}

// RequireAuth verifies the access JWT from either the HttpOnly sentriq_access_token
// cookie or the Authorization: Bearer header, enforces role == qa_engineer, active
// account status, and matching token_version, and stores the User in request context.
func RequireAuth(authSvc *auth.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authSvc == nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication service unavailable", nil)
				return
			}

			rawToken, ok := extractAccessToken(r)
			if !ok {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
				return
			}

			u, err := authSvc.AuthenticateAccessToken(r.Context(), rawToken)
			if err != nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid, expired, or revoked authentication token", nil)
				return
			}

			ctx := WithAuthenticatedUser(r.Context(), u)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func extractAccessToken(r *http.Request) (string, bool) {
	if c, err := r.Cookie(httpx.AccessTokenCookieName); err == nil {
		if val := strings.TrimSpace(c.Value); val != "" {
			return val, true
		}
	}

	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		return "", false
	}
	const bearerPrefix = "Bearer "
	if len(authHeader) > len(bearerPrefix) && strings.EqualFold(authHeader[:len(bearerPrefix)], bearerPrefix) {
		val := strings.TrimSpace(authHeader[len(bearerPrefix):])
		if val != "" {
			return val, true
		}
	}
	return "", false
}
