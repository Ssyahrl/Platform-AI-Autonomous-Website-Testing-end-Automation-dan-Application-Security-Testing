// Package targetaccount manages SENTRIQ target test accounts and sandbox email/OTP
// providers with AES-256-GCM+AAD encryption, SSRF-guarded connection testing,
// cross-project isolation, and transactional audit logging.
package targetaccount

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

const (
	// ProviderMailpit identifies a Mailpit HTTP sandbox provider.
	ProviderMailpit = "mailpit"
	// ProviderMailhog identifies a Mailhog HTTP sandbox provider.
	ProviderMailhog = "mailhog"
	// ProviderSandboxWebhook identifies an authorized HTTPS/lab sandbox OTP webhook.
	ProviderSandboxWebhook = "sandbox_webhook"

	// ConnNotTested indicates connection testing has not run yet.
	ConnNotTested = "not_tested"
	// ConnConnected indicates the provider responded with valid authenticated API data.
	ConnConnected = "connected"
	// ConnAuthFailed indicates the provider rejected credentials (HTTP 401/403).
	ConnAuthFailed = "auth_failed"
	// ConnTimeout indicates connection or response timed out.
	ConnTimeout = "timeout"
	// ConnUnavailable indicates the provider could not be reached or returned an error status.
	ConnUnavailable = "unavailable"
	// ConnInvalid indicates the endpoint violated SSRF/URL security policy.
	ConnInvalid = "invalid"

	// OriginManual marks a target account entered manually by the QA Engineer.
	OriginManual = "manual"
	// OriginAutoRegistered marks a target account created by an approved Playwright run.
	OriginAutoRegistered = "auto_registered"

	// StatusPending marks an account awaiting verification.
	StatusPending = "pending"
	// StatusVerified marks an account whose registration was verified.
	StatusVerified = "verified"
	// StatusLoginVerified marks an account verified via Playwright login execution.
	StatusLoginVerified = "login_verified"
	// StatusBlocked marks an account blocked by CAPTCHA, missing OTP, or consent policy.
	StatusBlocked = "blocked"
	// StatusRevoked marks an account revoked from further test execution.
	StatusRevoked = "revoked"

	minLabelLen        = 2
	maxLabelLen        = 120
	maxUsernameLen     = 150
	maxPasswordLen     = 512
	maxCredentialLen   = 4096
	maxProfileJSONSize = 8192
	maxSanitizedErrLen = 280
)

var (
	// ErrNilDB indicates a nil *sql.DB handle.
	ErrNilDB = errors.New("targetaccount: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx handle.
	ErrNilTx = errors.New("targetaccount: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service.
	ErrNilAuditService = errors.New("targetaccount: audit service must not be nil")
	// ErrNilVault indicates a nil Credential Vault.
	ErrNilVault = errors.New("targetaccount: credential vault must not be nil")
	// ErrValidation indicates syntactic/structural input validation failed (HTTP 400).
	ErrValidation = errors.New("targetaccount: validation failed")
	// ErrPolicyRejected indicates SSRF, scope, or domain policy rejected the request (HTTP 422).
	ErrPolicyRejected = errors.New("targetaccount: policy rejected request")
	// ErrNotFound indicates the requested project, target, provider, or account was not found (HTTP 404).
	ErrNotFound = errors.New("targetaccount: resource not found")
	// ErrForbidden indicates caller does not own the parent project (HTTP 403).
	ErrForbidden = errors.New("targetaccount: caller does not own resource")
	// ErrConflict indicates duplicate label/name, archived project, revoked account, or unready approval engine (HTTP 409).
	ErrConflict = errors.New("targetaccount: resource state conflict")

	bearerHeaderPattern = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	knownKeyPattern     = regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{12,}|nvapi-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})`)
)

// PolicyRejection wraps a non-sensitive 422 policy error reason and message.
type PolicyRejection struct {
	ReasonCode string
	Message    string
}

// Error returns the safe rejection message.
func (p *PolicyRejection) Error() string {
	if p == nil || p.Message == "" {
		return ErrPolicyRejected.Error()
	}
	return p.Message
}

// Unwrap supports errors.Is(err, ErrPolicyRejected).
func (p *PolicyRejection) Unwrap() error {
	return ErrPolicyRejected
}

// ConflictError wraps a non-sensitive 409 conflict reason and message.
type ConflictError struct {
	ReasonCode string
	Message    string
}

// Error returns the safe conflict message.
func (c *ConflictError) Error() string {
	if c == nil || c.Message == "" {
		return ErrConflict.Error()
	}
	return c.Message
}

// Unwrap supports errors.Is(err, ErrConflict).
func (c *ConflictError) Unwrap() error {
	return ErrConflict
}

// ActorContext captures the authenticated caller and optional client IP.
type ActorContext struct {
	UserID  string
	ActorIP *string
}

// TestEmailProvider represents a sandbox email/OTP provider bound to a project.
type TestEmailProvider struct {
	ID                   string             `json:"id"`
	ProjectID            string             `json:"project_id"`
	Name                 string             `json:"name"`
	ProviderKind         string             `json:"provider_kind"`
	EndpointURL          string             `json:"endpoint_url"`
	CredentialsEncrypted []byte             `json:"-"`
	CredentialsNonce     []byte             `json:"-"`
	HasCredentials       bool               `json:"has_credentials"`
	CredentialsMasked    *string            `json:"credentials_masked"`
	IsPrivateLab         bool               `json:"is_private_lab"`
	PrivateLabEndpoints  []ssrf.LabEndpoint `json:"private_lab_endpoints"`
	IsEnabled            bool               `json:"is_enabled"`
	ConnectionStatus     string             `json:"connection_status"`
	LastLatencyMs        *int               `json:"last_latency_ms"`
	LastError            *string            `json:"last_error"`
	LastTestedAt         *time.Time         `json:"last_tested_at"`
	CreatedBy            string             `json:"created_by"`
	CreatedAt            time.Time          `json:"created_at"`
	UpdatedAt            time.Time          `json:"updated_at"`
}

// UpsertEmailProviderInput holds caller parameters for PUT /projects/{projectId}/test-email-provider.
type UpsertEmailProviderInput struct {
	Name                string
	ProviderKind        string
	EndpointURL         string
	Credential          *string // #nosec G117 -- transient secret encrypted into Vault immediately
	ClearCredentials    bool
	IsPrivateLab        bool
	PrivateLabEndpoints []ssrf.LabEndpoint
	IsEnabled           bool
}

// String redacts secret credentials when formatted.
func (u UpsertEmailProviderInput) String() string {
	return fmt.Sprintf("UpsertEmailProviderInput{name:%s,kind:%s,credential:[REDACTED]}", u.Name, u.ProviderKind)
}

// EmailProviderTestResult reports the outcome of POST /projects/{projectId}/test-email-provider/test.
type EmailProviderTestResult struct {
	ProviderID       string    `json:"provider_id"`
	ProviderKind     string    `json:"provider_kind"`
	ConnectionStatus string    `json:"connection_status"`
	Reachable        bool      `json:"reachable"`
	LatencyMs        int       `json:"latency_ms"`
	Detail           string    `json:"detail"`
	CheckedAt        time.Time `json:"checked_at"`
}

// TargetAccount represents a persisted target website test account (never exposes secrets).
type TargetAccount struct {
	ID                   string     `json:"id"`
	ProjectID            string     `json:"project_id"`
	TargetID             string     `json:"target_id"`
	EmailProviderID      *string    `json:"email_provider_id"`
	CreatedByExecutionID *string    `json:"created_by_execution_id"`
	AccountLabel         string     `json:"account_label"`
	Username             *string    `json:"username"`
	Email                string     `json:"email"`
	PasswordEncrypted    []byte     `json:"-"`
	PasswordNonce        []byte     `json:"-"`
	PasswordMasked       string     `json:"password_masked"`
	ProfileDataEncrypted []byte     `json:"-"`
	ProfileDataNonce     []byte     `json:"-"`
	HasProfileData       bool       `json:"has_profile_data"`
	AccountOrigin        string     `json:"account_origin"`
	RegistrationStatus   string     `json:"registration_status"`
	BlockedReason        *string    `json:"blocked_reason"`
	CreatedBy            string     `json:"created_by"`
	RevokedAt            *time.Time `json:"revoked_at"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// CreateAccountInput holds parameters for POST /targets/{targetId}/accounts.
type CreateAccountInput struct {
	AccountLabel    string
	Username        *string
	Email           string
	Password        string // #nosec G117 -- transient secret encrypted into Vault immediately
	ProfileData     map[string]any
	EmailProviderID *string
}

// String redacts secret password when formatted.
func (c CreateAccountInput) String() string {
	return fmt.Sprintf("CreateAccountInput{label:%s,email:%s,password:[REDACTED]}", c.AccountLabel, c.Email)
}

// UpdateAccountInput holds partial update parameters for PATCH /target-accounts/{accountId}.
type UpdateAccountInput struct {
	AccountLabel     *string
	Username         *string
	Email            *string
	Password         *string // #nosec G117 -- transient secret; nil or empty retains existing encrypted password
	ProfileData      map[string]any
	HasProfileUpdate bool
	ClearProfileData bool
	EmailProviderID  *string
	ClearProviderID  bool
}

// String redacts secret password when formatted.
func (u UpdateAccountInput) String() string {
	return "UpdateAccountInput{password:[REDACTED]}"
}

// AccountTestResult reports the outcome of POST /target-accounts/{accountId}/test.
type AccountTestResult struct {
	AccountID       string    `json:"account_id"`
	TargetID        string    `json:"target_id"`
	VaultIntegrity  bool      `json:"vault_integrity"`
	TargetReachable bool      `json:"target_reachable"`
	LatencyMs       int       `json:"latency_ms"`
	Detail          string    `json:"detail"`
	CheckedAt       time.Time `json:"checked_at"`
}

// IsValidEmailProviderKind reports whether k is an allowed sandbox email provider kind.
func IsValidEmailProviderKind(k string) bool {
	return k == ProviderMailpit || k == ProviderMailhog || k == ProviderSandboxWebhook
}

// NormalizeLabel validates a non-empty display label (2..120 runes, no control chars).
func NormalizeLabel(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", ErrValidation
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", ErrValidation
		}
	}
	n := utf8.RuneCountInString(trimmed)
	if n < minLabelLen || n > maxLabelLen {
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeOptionalUsername validates an optional username (<=150 runes, no control chars).
func NormalizeOptionalUsername(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, nil
	}
	if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) > maxUsernameLen {
		return nil, ErrValidation
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, ErrValidation
		}
	}
	return &trimmed, nil
}

// ValidateTargetPassword ensures a target account password is non-empty, valid UTF-8, and without NUL bytes.
func ValidateTargetPassword(raw string) error {
	if raw == "" || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return ErrValidation
	}
	if utf8.RuneCountInString(raw) > maxPasswordLen {
		return ErrValidation
	}
	return nil
}

// EncodeOptionalProfileData serializes optional synthetic profile attributes with size bounds.
func EncodeOptionalProfileData(data map[string]any) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, ErrValidation
	}
	if len(encoded) > maxProfileJSONSize || strings.ContainsRune(string(encoded), 0) {
		return nil, ErrValidation
	}
	return encoded, nil
}

// MaskSecret produces a non-reversible masked representation (`****abcd` for len >= 8, else `********`).
func MaskSecret(raw string) string {
	trimmed := strings.TrimSpace(raw)
	runes := []rune(trimmed)
	if len(runes) < 8 {
		return "********"
	}
	tail := string(runes[len(runes)-4:])
	for _, r := range tail {
		if r < 0x21 || r > 0x7e {
			return "********"
		}
	}
	return "****" + tail
}

// SanitizeErrorMessage strips credentials, API tokens, and control characters from diagnostic errors.
func SanitizeErrorMessage(raw string, secrets ...string) string {
	msg := strings.TrimSpace(raw)
	if msg == "" {
		return ""
	}
	for _, sec := range secrets {
		if s := strings.TrimSpace(sec); s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	msg = bearerHeaderPattern.ReplaceAllString(msg, "Bearer [REDACTED]")
	msg = knownKeyPattern.ReplaceAllString(msg, "[REDACTED_KEY]")
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > maxSanitizedErrLen {
		msg = msg[:maxSanitizedErrLen] + "..."
	}
	return msg
}

// NormalizeTargetEmail reuses user.NormalizeEmail for target account emails.
func NormalizeTargetEmail(raw string) (string, error) {
	email, err := user.NormalizeEmail(raw)
	if err != nil {
		return "", ErrValidation
	}
	return email, nil
}

// NewUUIDv4 delegates to target.NewRandomUUIDv4.
func NewUUIDv4() (string, error) {
	return target.NewRandomUUIDv4()
}
