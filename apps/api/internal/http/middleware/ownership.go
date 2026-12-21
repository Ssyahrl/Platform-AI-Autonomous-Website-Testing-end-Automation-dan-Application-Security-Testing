package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

// ErrResourceNotFound is returned by a ResourceOwnerLookup when the requested
// resource identifier does not resolve to an existing record.
var ErrResourceNotFound = errors.New("middleware: target resource not found")

// ResourceOwnerLookup resolves the owning user UUID (for example created_by or
// actor_id) for the resource addressed by request r. Lookup implementations MUST
// return ErrResourceNotFound when no matching resource exists.
type ResourceOwnerLookup func(ctx context.Context, r *http.Request) (ownerID string, err error)

// OwnershipPolicy configures how RequireResourceOwner responds when an
// authenticated principal attempts to access a resource owned by another user.
type OwnershipPolicy struct {
	// HideExistenceOnForbidden causes cross-account access attempts to return
	// 404 RESOURCE_NOT_FOUND instead of 403 FORBIDDEN, preventing resource ID
	// enumeration across accounts when desired by the endpoint contract.
	HideExistenceOnForbidden bool
}

// CallerCanAccessOwner verifies that caller is an active qa_engineer whose user
// ID matches a non-empty ownerID.
func CallerCanAccessOwner(caller user.User, ownerID string) bool {
	trimmedOwner := strings.TrimSpace(ownerID)
	if trimmedOwner == "" {
		return false
	}
	if !caller.IsActive || caller.AccountStatus != user.StatusActive {
		return false
	}
	if caller.Role != user.RoleQAEngineer {
		return false
	}
	return caller.ID == trimmedOwner
}

// RequireResourceOwner enforces per-account resource ownership isolation on top
// of RequireAuth. Every cross-account access attempt is denied before reaching
// downstream handlers.
func RequireResourceOwner(lookup ResourceOwnerLookup, policy OwnershipPolicy) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, ok := AuthenticatedUserFromContext(r.Context())
			if !ok {
				httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
				return
			}
			if lookup == nil {
				httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Ownership policy is misconfigured", nil)
				return
			}

			ownerID, err := lookup(r.Context(), r)
			if err != nil {
				if errors.Is(err, ErrResourceNotFound) {
					httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Requested resource was not found", nil)
					return
				}
				httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify resource ownership", nil)
				return
			}

			if !CallerCanAccessOwner(caller, ownerID) {
				if policy.HideExistenceOnForbidden {
					httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Requested resource was not found", nil)
					return
				}
				httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this resource", nil)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
