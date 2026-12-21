package control

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sentriq/sentriq/workers/egress-proxy/internal/lease"
)

const maxAdminBodyBytes int64 = 1 << 20 // 1 MiB

// AdminHandler exposes Control Plane-only lease registration/revocation over Unix socket.
// Never expose this handler on sentriq-worker-internal or public network interfaces.
type AdminHandler struct {
	store      *lease.Store
	adminToken string
}

// NewAdminHandler builds an AdminHandler protecting endpoints with an optional constant-time shared token.
func NewAdminHandler(store *lease.Store, adminToken string) (*AdminHandler, error) {
	if store == nil {
		return nil, errors.New("control: lease store is required")
	}
	return &AdminHandler{
		store:      store,
		adminToken: strings.TrimSpace(adminToken),
	}, nil
}

// Routes returns an http.Handler serving /healthz and /v1/leases/* routes.
func (h *AdminHandler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("POST /v1/leases", h.withAuth(h.handleRegisterLease))
	mux.HandleFunc("GET /v1/leases/{executionId}", h.withAuth(h.handleGetLease))
	mux.HandleFunc("DELETE /v1/leases/{executionId}", h.withAuth(h.handleRevokeLease))
	return mux
}

func (h *AdminHandler) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.adminToken != "" {
			got := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(h.adminToken)) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized admin control request")
				return
			}
		}
		next(w, r)
	}
}

func (h *AdminHandler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *AdminHandler) handleRegisterLease(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req lease.RegisterRequest
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON lease registration payload")
		return
	}
	if dec.More() {
		writeJSONError(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return
	}

	summary, err := h.store.Register(req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, summary)
}

func (h *AdminHandler) handleGetLease(w http.ResponseWriter, r *http.Request) {
	execID := r.PathValue("executionId")
	summary, ok := h.store.GetSummary(execID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "lease not found")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (h *AdminHandler) handleRevokeLease(w http.ResponseWriter, r *http.Request) {
	execID := r.PathValue("executionId")
	if !h.store.Revoke(execID) {
		writeJSONError(w, http.StatusNotFound, "lease not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"execution_id": execID, "revoked": true})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
