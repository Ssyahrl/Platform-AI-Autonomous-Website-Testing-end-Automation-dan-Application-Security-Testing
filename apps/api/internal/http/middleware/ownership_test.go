package middleware_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func activeQAUser(id string) user.User {
	return user.User{
		ID:            id,
		Email:         "qa@sentriq.local",
		FullName:      "QA Engineer",
		Role:          user.RoleQAEngineer,
		AccountStatus: user.StatusActive,
		IsActive:      true,
	}
}

func TestCallerCanAccessOwner(t *testing.T) {
	t.Parallel()

	owner := activeQAUser("11111111-1111-1111-1111-111111111111")
	if !middleware.CallerCanAccessOwner(owner, owner.ID) {
		t.Fatal("expected matching active qa_engineer owner to be authorized")
	}
	if middleware.CallerCanAccessOwner(owner, "22222222-2222-2222-2222-222222222222") {
		t.Fatal("expected cross-account ownerID to be denied")
	}
	if middleware.CallerCanAccessOwner(owner, "   ") {
		t.Fatal("expected empty ownerID to be denied")
	}

	disabled := owner
	disabled.IsActive = false
	if middleware.CallerCanAccessOwner(disabled, owner.ID) {
		t.Fatal("expected disabled account to be denied")
	}

	wrongRole := owner
	wrongRole.Role = "admin"
	if middleware.CallerCanAccessOwner(wrongRole, owner.ID) {
		t.Fatal("expected non-qa_engineer role to be denied")
	}
}

func TestRequireResourceOwnerEnforcement(t *testing.T) {
	t.Parallel()

	const ownerUUID = "11111111-1111-1111-1111-111111111111"
	const otherUUID = "22222222-2222-2222-2222-222222222222"

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	t.Run("unauthenticated_rejected_401", func(t *testing.T) {
		t.Parallel()
		mw := middleware.RequireResourceOwner(func(context.Context, *http.Request) (string, error) {
			return ownerUUID, nil
		}, middleware.OwnershipPolicy{})

		req := httptest.NewRequest(http.MethodGet, "/resource/1", nil)
		rec := httptest.NewRecorder()
		mw(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("matching_owner_allowed_200", func(t *testing.T) {
		t.Parallel()
		mw := middleware.RequireResourceOwner(func(context.Context, *http.Request) (string, error) {
			return ownerUUID, nil
		}, middleware.OwnershipPolicy{})

		req := httptest.NewRequest(http.MethodGet, "/resource/1", nil)
		req = req.WithContext(middleware.WithAuthenticatedUser(req.Context(), activeQAUser(ownerUUID)))
		rec := httptest.NewRecorder()
		mw(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("cross_account_denied_403", func(t *testing.T) {
		t.Parallel()
		calledDownstream := false
		guardedHandler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			calledDownstream = true
		})

		mw := middleware.RequireResourceOwner(func(context.Context, *http.Request) (string, error) {
			return ownerUUID, nil
		}, middleware.OwnershipPolicy{})

		req := httptest.NewRequest(http.MethodGet, "/resource/1", nil)
		req = req.WithContext(middleware.WithAuthenticatedUser(req.Context(), activeQAUser(otherUUID)))
		rec := httptest.NewRecorder()
		mw(guardedHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 FORBIDDEN, got %d (%s)", rec.Code, rec.Body.String())
		}
		if calledDownstream {
			t.Fatal("downstream handler must never execute on cross-account denial")
		}

		var errEnv httpx.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errEnv); err != nil {
			t.Fatalf("unmarshal ErrorResponse: %v", err)
		}
		if errEnv.Error.Code != "FORBIDDEN" {
			t.Fatalf("expected FORBIDDEN error code, got %q", errEnv.Error.Code)
		}
	})

	t.Run("cross_account_concealed_404", func(t *testing.T) {
		t.Parallel()
		mw := middleware.RequireResourceOwner(func(context.Context, *http.Request) (string, error) {
			return ownerUUID, nil
		}, middleware.OwnershipPolicy{HideExistenceOnForbidden: true})

		req := httptest.NewRequest(http.MethodGet, "/resource/1", nil)
		req = req.WithContext(middleware.WithAuthenticatedUser(req.Context(), activeQAUser(otherUUID)))
		rec := httptest.NewRecorder()
		mw(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 RESOURCE_NOT_FOUND, got %d", rec.Code)
		}
	})

	t.Run("missing_resource_returns_404", func(t *testing.T) {
		t.Parallel()
		mw := middleware.RequireResourceOwner(func(context.Context, *http.Request) (string, error) {
			return "", middleware.ErrResourceNotFound
		}, middleware.OwnershipPolicy{})

		req := httptest.NewRequest(http.MethodGet, "/resource/missing", nil)
		req = req.WithContext(middleware.WithAuthenticatedUser(req.Context(), activeQAUser(ownerUUID)))
		rec := httptest.NewRecorder()
		mw(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("lookup_error_returns_500", func(t *testing.T) {
		t.Parallel()
		mw := middleware.RequireResourceOwner(func(context.Context, *http.Request) (string, error) {
			return "", errors.New("db timeout")
		}, middleware.OwnershipPolicy{})

		req := httptest.NewRequest(http.MethodGet, "/resource/1", nil)
		req = req.WithContext(middleware.WithAuthenticatedUser(req.Context(), activeQAUser(ownerUUID)))
		rec := httptest.NewRecorder()
		mw(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rec.Code)
		}
	})
}
