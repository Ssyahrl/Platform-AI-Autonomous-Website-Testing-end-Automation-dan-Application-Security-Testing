// Package handlers implements HTTP transport handlers for SENTRIQ API v1 domains.
package handlers

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

// LoginRequestDTO matches OpenAPI components.schemas.LoginRequest.
type LoginRequestDTO struct {
	Email    string `json:"email"`
	Password string `json:"password"` // #nosec G117 -- inbound request decoding struct; never serialized or logged
}

// UserProfileDTO matches OpenAPI components.schemas.UserProfile.
type UserProfileDTO struct {
	ID            string  `json:"id"`
	Email         string  `json:"email"`
	FullName      string  `json:"full_name"`
	Role          string  `json:"role"`
	AccountStatus string  `json:"account_status"`
	IsOwner       bool    `json:"is_owner"`
	LastLoginAt   *string `json:"last_login_at"`
}

// LoginResponseDTO matches OpenAPI components.schemas.LoginResponse.
type LoginResponseDTO struct {
	User      UserProfileDTO `json:"user"`
	ExpiresIn int            `json:"expires_in"`
}

// CreateInvitationRequestDTO matches OpenAPI components.schemas.CreateInvitationRequest.
type CreateInvitationRequestDTO struct {
	Email    string `json:"email"`
	FullName string `json:"full_name"`
}

// CreateInvitationResponseDTO matches OpenAPI components.schemas.CreateInvitationResponse.
type CreateInvitationResponseDTO struct {
	UserID          string `json:"user_id"`
	Email           string `json:"email"`
	InvitationToken string `json:"invitation_token"` // #nosec G117 -- one-time plaintext invitation token returned strictly on creation per OpenAPI contract
	ExpiresAt       string `json:"expires_at"`
}

// AcceptInvitationRequestDTO matches OpenAPI components.schemas.AcceptInvitationRequest.
type AcceptInvitationRequestDTO struct {
	Token    string `json:"token"`    // #nosec G117 -- inbound single-use invitation token decoding struct; never serialized or logged
	Password string `json:"password"` // #nosec G117 -- inbound password decoding struct; never serialized or logged
}

// AuthHandler serves /api/v1/auth/{login,refresh,logout,me,invitations,accept-invitation}.
type AuthHandler struct {
	authSvc       *auth.Service
	auditSvc      *auditlog.Service
	limiter       *auth.LoginRateLimiter
	acceptLimiter *auth.LoginRateLimiter
	cookieSecure  bool
	logger        *slog.Logger
}

// NewAuthHandler constructs an AuthHandler.
func NewAuthHandler(
	authSvc *auth.Service,
	auditSvc *auditlog.Service,
	limiter *auth.LoginRateLimiter,
	cookieSecure bool,
	logger *slog.Logger,
) *AuthHandler {
	if limiter == nil {
		limiter = auth.NewLoginRateLimiter(auth.DefaultMaxLoginFailures, auth.DefaultLoginFailureWindow)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &AuthHandler{
		authSvc:       authSvc,
		auditSvc:      auditSvc,
		limiter:       limiter,
		acceptLimiter: auth.NewLoginRateLimiter(auth.DefaultMaxLoginFailures, auth.DefaultLoginFailureWindow),
		cookieSecure:  cookieSecure,
		logger:        logger,
	}
}

// SetAcceptLimiter overrides the rate limiter used for POST /api/v1/auth/accept-invitation.
func (h *AuthHandler) SetAcceptLimiter(limiter *auth.LoginRateLimiter) {
	if limiter != nil {
		h.acceptLimiter = limiter
	}
}

// HandleLogin handles POST /api/v1/auth/login.
func (h *AuthHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequestDTO
	if status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req); !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	normEmail, err := auth.ValidateLoginCredentialsFormat(req.Email, req.Password)
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Email must be valid and password must be 8..128 characters", nil)
		return
	}

	clientIP := httpx.ExtractClientIP(r)
	rateKeyIP := rateLimitKeyIP(r, clientIP)

	if allowed, retryAfter := h.limiter.Check(rateKeyIP, normEmail); !allowed {
		h.writeRateLimited(w, r, clientIP, retryAfter, "auth.login_rate_limited", "Too many failed login attempts; please try again later")
		return
	}

	res, err := h.authSvc.Login(r.Context(), normEmail, req.Password, clientIP)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidCredentials):
			h.limiter.RecordFailure(rateKeyIP, normEmail)
			httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid email or password", nil)
			return
		case errors.Is(err, auth.ErrValidation):
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid login request parameters", nil)
			return
		default:
			h.logger.Error("auth_login_failed_internal",
				slog.String("request_id", chimw.GetReqID(r.Context())),
			)
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Authentication failed due to an internal error", nil)
			return
		}
	}

	h.limiter.Reset(rateKeyIP, normEmail)
	httpx.SetSessionCookies(w, res.AccessToken, res.RefreshToken, h.cookieSecure)
	httpx.WriteJSON(w, http.StatusOK, toLoginResponseDTO(res))
}

// HandleRefresh handles POST /api/v1/auth/refresh.
func (h *AuthHandler) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(httpx.RefreshTokenCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		httpx.ClearSessionCookies(w, h.cookieSecure)
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Refresh token cookie is required", nil)
		return
	}

	res, err := h.authSvc.Refresh(r.Context(), cookie.Value, httpx.ExtractClientIP(r))
	if err != nil {
		if errors.Is(err, auth.ErrInvalidToken) || errors.Is(err, auth.ErrTokenExpired) || errors.Is(err, auth.ErrSessionRevoked) {
			httpx.ClearSessionCookies(w, h.cookieSecure)
			httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid, expired, or rotated refresh token", nil)
			return
		}
		h.logger.Error("auth_refresh_failed_internal",
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Token refresh failed due to an internal error", nil)
		return
	}

	httpx.SetSessionCookies(w, res.AccessToken, res.RefreshToken, h.cookieSecure)
	httpx.WriteJSON(w, http.StatusOK, toLoginResponseDTO(res))
}

// HandleLogout handles POST /api/v1/auth/logout.
func (h *AuthHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}

	if err := h.authSvc.Logout(r.Context(), u.ID, httpx.ExtractClientIP(r)); err != nil {
		h.logger.Error("auth_logout_failed_internal",
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Logout failed due to an internal error", nil)
		return
	}

	httpx.ClearSessionCookies(w, h.cookieSecure)
	w.WriteHeader(http.StatusNoContent)
}

// HandleMe handles GET /api/v1/auth/me.
func (h *AuthHandler) HandleMe(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toUserProfileDTO(u))
}

// HandleCreateInvitation handles POST /api/v1/auth/invitations.
func (h *AuthHandler) HandleCreateInvitation(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}

	var req CreateInvitationRequestDTO
	if status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req); !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	res, err := h.authSvc.CreateInvitation(r.Context(), u.ID, req.Email, req.FullName, httpx.ExtractClientIP(r))
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrValidation):
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Email must be valid and full_name must be 2..150 characters", nil)
			return
		case errors.Is(err, auth.ErrInvalidCredentials), errors.Is(err, auth.ErrSessionRevoked):
			httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authenticated account is inactive or unauthorized", nil)
			return
		case errors.Is(err, auth.ErrUserAlreadyExists):
			httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "A user with this email already exists", nil)
			return
		case errors.Is(err, auth.ErrInvitationPending):
			httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "An active invitation already exists for this email", nil)
			return
		default:
			h.logger.Error("auth_create_invitation_failed_internal",
				slog.String("request_id", chimw.GetReqID(r.Context())),
			)
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Invitation creation failed due to an internal error", nil)
			return
		}
	}

	httpx.WriteJSON(w, http.StatusCreated, CreateInvitationResponseDTO{
		UserID:          res.UserID,
		Email:           res.Email,
		InvitationToken: res.InvitationToken,
		ExpiresAt:       res.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// HandleAcceptInvitation handles POST /api/v1/auth/accept-invitation.
func (h *AuthHandler) HandleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	var req AcceptInvitationRequestDTO
	if status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req); !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	clientIP := httpx.ExtractClientIP(r)
	rateKeyIP := rateLimitKeyIP(r, clientIP)

	const acceptRateScope = "accept-invitation"
	if allowed, retryAfter := h.acceptLimiter.Check(rateKeyIP, acceptRateScope); !allowed {
		h.writeRateLimited(w, r, clientIP, retryAfter, "auth.accept_invitation_rate_limited", "Too many failed invitation acceptance attempts; please try again later")
		return
	}

	activatedUser, err := h.authSvc.AcceptInvitation(r.Context(), req.Token, req.Password, clientIP)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrValidation):
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invitation token (min 16 chars) and password (12..128 chars) are required", nil)
			return
		case errors.Is(err, auth.ErrInvitationInvalidOrExpired):
			h.acceptLimiter.RecordFailure(rateKeyIP, acceptRateScope)
			httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid or expired invitation token", nil)
			return
		case errors.Is(err, auth.ErrInvitationAlreadyConsumed):
			h.acceptLimiter.RecordFailure(rateKeyIP, acceptRateScope)
			httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Invitation has already been consumed or account is not pending", nil)
			return
		default:
			h.logger.Error("auth_accept_invitation_failed_internal",
				slog.String("request_id", chimw.GetReqID(r.Context())),
			)
			httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Invitation acceptance failed due to an internal error", nil)
			return
		}
	}

	h.acceptLimiter.Reset(rateKeyIP, acceptRateScope)
	httpx.WriteJSON(w, http.StatusOK, toUserProfileDTO(activatedUser))
}

func rateLimitKeyIP(r *http.Request, clientIP *string) string {
	if clientIP != nil {
		return *clientIP
	}
	return r.RemoteAddr
}

func (h *AuthHandler) writeRateLimited(
	w http.ResponseWriter,
	r *http.Request,
	clientIP *string,
	retryAfter time.Duration,
	eventType string,
	msg string,
) {
	retrySecs := int(math.Ceil(retryAfter.Seconds()))
	if retrySecs < 1 {
		retrySecs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
	if h.auditSvc != nil {
		_, _ = h.auditSvc.Record(r.Context(), auditlog.EntryInput{
			ActorIP:    clientIP,
			EventType:  eventType,
			EntityType: "users",
			EntityID:   "rate_limit",
			Metadata: map[string]any{
				"retry_after_sec": retrySecs,
			},
		})
	}
	httpx.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", msg, nil)
}

func toUserProfileDTO(u user.User) UserProfileDTO {
	var lastLogin *string
	if u.LastLoginAt != nil {
		formatted := u.LastLoginAt.UTC().Format(time.RFC3339)
		lastLogin = &formatted
	}
	return UserProfileDTO{
		ID:            u.ID,
		Email:         u.Email,
		FullName:      u.FullName,
		Role:          u.Role,
		AccountStatus: u.AccountStatus,
		IsOwner:       u.IsOwner,
		LastLoginAt:   lastLogin,
	}
}

func toLoginResponseDTO(res auth.SessionResult) LoginResponseDTO {
	return LoginResponseDTO{
		User:      toUserProfileDTO(res.User),
		ExpiresIn: res.ExpiresIn,
	}
}
