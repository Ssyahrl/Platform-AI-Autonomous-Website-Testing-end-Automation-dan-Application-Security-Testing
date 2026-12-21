package middleware

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

type workerClaimsContextKey struct{}

// WithAuthenticatedWorker attaches verified Ed25519 worker token claims to ctx.
func WithAuthenticatedWorker(ctx context.Context, claims execution.WorkerTokenClaims) context.Context {
	return context.WithValue(ctx, workerClaimsContextKey{}, claims)
}

// AuthenticatedWorkerFromContext retrieves verified worker token claims from ctx.
func AuthenticatedWorkerFromContext(ctx context.Context) (execution.WorkerTokenClaims, bool) {
	claims, ok := ctx.Value(workerClaimsContextKey{}).(execution.WorkerTokenClaims)
	return claims, ok
}

// RequireWorkerAuth verifies an Ed25519 Bearer JWT issued by the Control Plane,
// explicitly rejects browser session cookies, and binds the token's execution_id
// claim to the {executionId} URL route parameter.
func RequireWorkerAuth(verifier *execution.WorkerTokenVerifier, nowFn func() time.Time) func(http.Handler) http.Handler {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if verifier == nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication verifier unavailable", nil)
				return
			}

			rawToken, ok := extractBearerOnlyToken(r)
			if !ok {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker bearer authentication required", nil)
				return
			}

			claims, err := verifier.ParseAndVerify(rawToken, nowFn())
			if err != nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid or expired worker authentication token", nil)
				return
			}

			if rawExecID := chi.URLParam(r, "executionId"); rawExecID != "" {
				normExecID, valid := project.NormalizeUUID(rawExecID)
				if !valid {
					httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid execution identifier", nil)
					return
				}
				if claims.ExecutionID != normExecID {
					httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Worker token is not authorized for this execution", nil)
					return
				}
			}

			next.ServeHTTP(w, r.WithContext(WithAuthenticatedWorker(r.Context(), claims)))
		})
	}
}

// RequireWorkerExecutionMatch enforces that {executionId} in the matched Chi route exists,
// is a valid canonical UUID, and equals the authenticated worker token's execution_id claim.
func RequireWorkerExecutionMatch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := AuthenticatedWorkerFromContext(r.Context())
		if !ok {
			httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
			return
		}
		normExecID, valid := project.NormalizeUUID(chi.URLParam(r, "executionId"))
		if !valid {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid execution identifier", nil)
			return
		}
		if claims.ExecutionID != normExecID {
			httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Worker token is not authorized for this execution", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func extractBearerOnlyToken(r *http.Request) (string, bool) {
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
