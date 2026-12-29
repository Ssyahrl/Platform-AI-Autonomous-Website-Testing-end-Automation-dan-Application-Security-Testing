// Package githubconn implements read-only GitHub account/app connections,
// Vault-backed credential storage, SSRF-guarded GitHub REST API reads,
// rate-limit/timeout handling, and project repository association for E10-T01.
package githubconn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// AuthTypeFineGrainedPAT uses a least-privilege read-only GitHub Personal Access Token.
	AuthTypeFineGrainedPAT = "fine_grained_pat"
	// AuthTypeGitHubAppInstallation uses a GitHub App installation ID + App ID + RSA private key PEM
	// exchanged on demand for a short-lived read-only installation access token.
	AuthTypeGitHubAppInstallation = "github_app_installation"

	// StatusActive indicates the credential passed validation and is usable read-only.
	StatusActive = "active"
	// StatusInvalid indicates validation failed (e.g., expired, bad key, revoked on GitHub).
	StatusInvalid = "invalid"
	// StatusRevoked indicates the user explicitly revoked the connection and wiped the credential.
	StatusRevoked = "revoked"
	// StatusDisconnected indicates the user disconnected the connection and wiped the credential.
	StatusDisconnected = "disconnected"

	// DefaultAPIBaseURL is the canonical GitHub REST API base URL.
	DefaultAPIBaseURL = "https://api.github.com"
	// DefaultRequestTimeout bounds outbound GitHub API requests.
	DefaultRequestTimeout = 15 * time.Second
	// DefaultMaxRetries bounds safe retries for transient idempotent GET errors.
	DefaultMaxRetries = 2
	// DefaultMaxContentBytes caps read-only file previews returned to the Control Plane/UI.
	DefaultMaxContentBytes = 256 * 1024
	// DefaultMaxTreeEntries caps read-only repository tree listings.
	DefaultMaxTreeEntries = 500
	// MaxLabelLength bounds connection label length.
	MaxLabelLength = 120
	// MaxTokenLength bounds PAT input length.
	MaxTokenLength = 4096
	// MaxPrivateKeyLength bounds GitHub App PEM private key length.
	MaxPrivateKeyLength = 16384
)

// Error classification codes surfaced safely to API/UI/audit (never containing secrets).
const (
	ErrCodeInvalidCredential   = "GITHUB_INVALID_CREDENTIAL" // #nosec G101 -- error classification code, not a credential
	ErrCodeRevokedCredential   = "GITHUB_REVOKED_CREDENTIAL" // #nosec G101 -- error classification code, not a credential
	ErrCodePermissionDenied    = "GITHUB_PERMISSION_DENIED"
	ErrCodePrivateAuthRequired = "GITHUB_PRIVATE_AUTH_REQUIRED"
	ErrCodeRateLimited         = "GITHUB_RATE_LIMITED"
	ErrCodeNotFound            = "GITHUB_RESOURCE_NOT_FOUND"
	ErrCodeTimeout             = "GITHUB_TIMEOUT"
	ErrCodeUpstreamError       = "GITHUB_UPSTREAM_ERROR"
	ErrCodeSSRFBlocked         = "GITHUB_SSRF_BLOCKED"
	ErrCodeReadOnlyViolation   = "GITHUB_READ_ONLY_VIOLATION"
	ErrCodeConnectionInactive  = "GITHUB_CONNECTION_INACTIVE"
	ErrCodeContentTooLarge     = "GITHUB_CONTENT_TOO_LARGE"
	ErrCodeBinaryContent       = "GITHUB_BINARY_CONTENT"
	ErrCodeInvalidPath         = "GITHUB_INVALID_PATH"
)

var (
	// ErrNilDB indicates a nil *sql.DB was provided.
	ErrNilDB = errors.New("githubconn: database handle must not be nil")
	// ErrNilVault indicates a nil Credential Vault was provided.
	ErrNilVault = errors.New("githubconn: credential vault must not be nil")
	// ErrNilAudit indicates a nil auditlog service was provided.
	ErrNilAudit = errors.New("githubconn: audit service must not be nil")
	// ErrValidation indicates syntactic/structural input validation failure (HTTP 400).
	ErrValidation = errors.New("githubconn: validation failed")
	// ErrNotFound indicates the connection, project, or target was not found (HTTP 404).
	ErrNotFound = errors.New("githubconn: resource not found")
	// ErrForbidden indicates cross-user or cross-project access denial (HTTP 403).
	ErrForbidden = errors.New("githubconn: caller does not own resource")
	// ErrConflict indicates duplicate label, archived project, or running execution (HTTP 409).
	ErrConflict = errors.New("githubconn: conflict")
	// ErrConnectionInactive indicates the connection was revoked, disconnected, or invalid (HTTP 409).
	ErrConnectionInactive = errors.New("githubconn: connection is not active")
	// ErrReadOnlyViolation indicates an attempt to perform a mutating GitHub request.
	ErrReadOnlyViolation = errors.New("githubconn: mutating GitHub operations are forbidden")
	// ErrPrivateAccessUnconfirmed indicates private repo association lacked explicit user authorization.
	ErrPrivateAccessUnconfirmed = errors.New("githubconn: explicit authorization required to associate private repository")

	repoSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	refPatternRe  = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)
)

// APIError is a classified, secret-free error returned by the GitHub REST client.
type APIError struct {
	Code        string
	StatusCode  int
	Message     string
	RetryAfter  time.Duration
	ResetAt     *time.Time
	Remaining   *int
	UnwrappedTo error
}

// Error implements error using only safe, non-secret text.
func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// Unwrap supports errors.Is classification.
func (e *APIError) Unwrap() error {
	return e.UnwrappedTo
}

// ConnectionCredential is the plaintext Vault payload (never serialized to API responses or logs).
type ConnectionCredential struct {
	AuthType       string `json:"auth_type"`
	Token          string `json:"token,omitempty"`           // #nosec G117 -- encrypted in Vault immediately
	PrivateKeyPEM  string `json:"private_key_pem,omitempty"` // #nosec G117 -- encrypted in Vault immediately
	AppID          int64  `json:"app_id,omitempty"`
	InstallationID int64  `json:"installation_id,omitempty"`
}

// String redacts all secret material.
func (c ConnectionCredential) String() string {
	return fmt.Sprintf("ConnectionCredential{auth_type:%s,secret:[REDACTED]}", c.AuthType)
}

// GoString redacts all secret material.
func (c ConnectionCredential) GoString() string {
	return c.String()
}

// LogValue ensures slog never prints credential secrets.
func (c ConnectionCredential) LogValue() slog.Value {
	return slog.StringValue("[REDACTED_GITHUB_CREDENTIAL]")
}

// Connection represents a persisted github_connections record (strictly secret-free for API).
type Connection struct {
	ID                 string     `json:"id"`
	UserID             string     `json:"user_id"`
	AuthType           string     `json:"auth_type"`
	Label              string     `json:"label"`
	APIBaseURL         string     `json:"api_base_url"`
	GitHubAccountLogin string     `json:"github_account_login"`
	GitHubAccountID    *int64     `json:"github_account_id"`
	GitHubAccountType  string     `json:"github_account_type"`
	InstallationID     *int64     `json:"installation_id"`
	AppID              *int64     `json:"app_id"`
	HasCredential      bool       `json:"has_credential"`
	TokenFingerprint   string     `json:"token_fingerprint"`
	GrantedScopes      []string   `json:"granted_scopes"`
	PermissionWarning  string     `json:"permission_warning"`
	ReadOnlyEnforced   bool       `json:"read_only_enforced"`
	Status             string     `json:"status"`
	LastErrorCode      *string    `json:"last_error_code"`
	LastValidatedAt    *time.Time `json:"last_validated_at"`
	RateLimitRemaining *int       `json:"rate_limit_remaining"`
	RateLimitResetAt   *time.Time `json:"rate_limit_reset_at"`
	RevokedAt          *time.Time `json:"revoked_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`

	// Encrypted Vault columns (never serialized to JSON).
	CredentialEncrypted []byte `json:"-"`
	CredentialNonce     []byte `json:"-"`
}

// RateLimitInfo captures GitHub rate-limit headers from an API response.
type RateLimitInfo struct {
	Limit     *int       `json:"limit,omitempty"`
	Remaining *int       `json:"remaining,omitempty"`
	ResetAt   *time.Time `json:"reset_at,omitempty"`
}

// IdentityInfo captures the authenticated GitHub principal or installation identity.
type IdentityInfo struct {
	Login             string
	AccountID         *int64
	AccountType       string
	GrantedScopes     []string
	PermissionWarning string
	RateLimit         RateLimitInfo
}

// RepoPermissions captures read-only permission visibility reported by GitHub.
type RepoPermissions struct {
	Pull     bool `json:"pull"`
	Push     bool `json:"push"`
	Admin    bool `json:"admin"`
	Maintain bool `json:"maintain,omitempty"`
	Triage   bool `json:"triage,omitempty"`
}

// RepositorySummary represents sanitized GitHub repository metadata.
type RepositorySummary struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	FullName      string          `json:"full_name"`
	Owner         string          `json:"owner"`
	Private       bool            `json:"private"`
	Archived      bool            `json:"archived"`
	Disabled      bool            `json:"disabled"`
	Fork          bool            `json:"fork"`
	DefaultBranch string          `json:"default_branch"`
	Description   string          `json:"description"`
	Language      string          `json:"language"`
	SizeKB        int64           `json:"size_kb"`
	HTMLURL       string          `json:"html_url"`
	CloneURL      string          `json:"clone_url"`
	Visibility    string          `json:"visibility"`
	PushedAt      *time.Time      `json:"pushed_at"`
	UpdatedAt     *time.Time      `json:"updated_at"`
	Permissions   RepoPermissions `json:"permissions"`
}

// RepositoryListResult wraps paginated GitHub repository listing results.
type RepositoryListResult struct {
	Items     []RepositorySummary `json:"items"`
	Page      int                 `json:"page"`
	PerPage   int                 `json:"per_page"`
	HasMore   bool                `json:"has_more"`
	RateLimit RateLimitInfo       `json:"rate_limit"`
}

// TreeEntry describes one file or directory entry from a read-only GitHub tree lookup.
type TreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"` // blob | tree | commit
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

// TreeResult wraps a bounded read-only repository tree response.
type TreeResult struct {
	Owner     string        `json:"owner"`
	Repo      string        `json:"repo"`
	Ref       string        `json:"ref"`
	Truncated bool          `json:"truncated"`
	Entries   []TreeEntry   `json:"entries"`
	RateLimit RateLimitInfo `json:"rate_limit"`
}

// ContentResult represents a bounded, secret-redacted read-only file preview.
type ContentResult struct {
	Owner     string        `json:"owner"`
	Repo      string        `json:"repo"`
	Path      string        `json:"path"`
	Ref       string        `json:"ref"`
	SHA       string        `json:"sha"`
	Size      int64         `json:"size"`
	Content   string        `json:"content"`
	Redacted  bool          `json:"redacted"`
	RateLimit RateLimitInfo `json:"rate_limit"`
}

// AssociatedRepo represents a project_targets row linked to a github_connections record.
type AssociatedRepo struct {
	TargetID            string  `json:"target_id"`
	ProjectID           string  `json:"project_id"`
	Name                string  `json:"name"`
	RepoURL             string  `json:"repo_url"`
	DefaultBranch       *string `json:"default_branch"`
	AuthorizationStatus string  `json:"authorization_status"`
	AuthorizationNote   string  `json:"authorization_note"`
	ValidationStatus    string  `json:"validation_status"`
	GitHubConnectionID  *string `json:"github_connection_id"`
	ConnectionLabel     *string `json:"connection_label,omitempty"`
	ConnectionStatus    *string `json:"connection_status,omitempty"`
	GitHubAccountLogin  *string `json:"github_account_login,omitempty"`
	ReadOnlyEnforced    bool    `json:"read_only_enforced"`
	CreatedAt           string  `json:"created_at"`
}

// CreateConnectionInput holds inputs for connecting a GitHub credential.
type CreateConnectionInput struct {
	Label          string
	AuthType       string
	Token          string // #nosec G117 -- transient input encrypted in Vault immediately
	PrivateKeyPEM  string // #nosec G117 -- transient input encrypted in Vault immediately
	AppID          *int64
	InstallationID *int64
}

// String redacts secret fields.
func (i CreateConnectionInput) String() string {
	return fmt.Sprintf("CreateConnectionInput{label:%q,auth_type:%s,secret:[REDACTED]}", i.Label, i.AuthType)
}

// AssociateRepoInput binds a selected GitHub repository to a SENTRIQ project.
type AssociateRepoInput struct {
	ConnectionID         string
	Owner                string
	Repo                 string
	Name                 string
	DefaultBranch        string
	AuthorizationStatus  string
	AuthorizationNote    string
	ConfirmPrivateAccess bool
}

// ActorContext captures the authenticated caller and optional client IP for audit logs.
type ActorContext struct {
	UserID  string
	ActorIP *string
}

// FingerprintSecret returns a non-reversible truncated SHA-256 tag (never includes raw secret prefix).
func FingerprintSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

// NormalizeLabel trims and validates a connection display label.
func NormalizeLabel(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("%w: label must be valid UTF-8", ErrValidation)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: label cannot contain control characters", ErrValidation)
		}
	}
	n := utf8.RuneCountInString(trimmed)
	if n < 2 || n > MaxLabelLength {
		return "", fmt.Errorf("%w: label must be 2..%d characters", ErrValidation, MaxLabelLength)
	}
	return trimmed, nil
}

// ValidateRepoOwnerAndName enforces strict GitHub owner/repo path segments.
func ValidateRepoOwnerAndName(owner, repo string) (string, string, error) {
	o := strings.TrimSpace(owner)
	r := strings.TrimSuffix(strings.TrimSpace(repo), ".git")
	if !repoSegmentRe.MatchString(o) || !repoSegmentRe.MatchString(r) || o == "." || o == ".." || r == "." || r == ".." {
		return "", "", fmt.Errorf("%w: invalid GitHub owner or repository name", ErrValidation)
	}
	return o, r, nil
}

// ValidateRef validates a git branch, tag, or commit ref safely.
func ValidateRef(raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", nil
	}
	if strings.Contains(ref, "..") || strings.ContainsAny(ref, "?#\\ \t\r\n\x00:") || !refPatternRe.MatchString(ref) {
		return "", fmt.Errorf("%w: invalid git ref", ErrValidation)
	}
	return ref, nil
}

// ValidateRepoRelativePath prevents path traversal, absolute paths, and NUL/control bytes.
func ValidateRepoRelativePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: path is required", ErrValidation)
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") || strings.ContainsAny(trimmed, "\\\x00?#") {
		return "", &APIError{Code: ErrCodeInvalidPath, Message: "Repository path must be relative without special characters", UnwrappedTo: ErrValidation}
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", &APIError{Code: ErrCodeInvalidPath, Message: "Repository path traversal is forbidden", UnwrappedTo: ErrValidation}
		}
	}
	return trimmed, nil
}

// ValidateCredentialInput validates auth_type and required credential fields fail-closed.
func ValidateCredentialInput(in CreateConnectionInput) (ConnectionCredential, error) {
	authType := strings.TrimSpace(in.AuthType)
	switch authType {
	case AuthTypeFineGrainedPAT:
		tok := strings.TrimSpace(in.Token)
		if tok == "" {
			return ConnectionCredential{}, fmt.Errorf("%w: token is required for fine_grained_pat", ErrValidation)
		}
		if len(tok) > MaxTokenLength || strings.ContainsAny(tok, "\r\n\x00 \t") {
			return ConnectionCredential{}, fmt.Errorf("%w: invalid token format or length", ErrValidation)
		}
		return ConnectionCredential{
			AuthType: AuthTypeFineGrainedPAT,
			Token:    tok,
		}, nil
	case AuthTypeGitHubAppInstallation:
		if in.AppID == nil || *in.AppID <= 0 {
			return ConnectionCredential{}, fmt.Errorf("%w: positive app_id is required for github_app_installation", ErrValidation)
		}
		if in.InstallationID == nil || *in.InstallationID <= 0 {
			return ConnectionCredential{}, fmt.Errorf("%w: positive installation_id is required for github_app_installation", ErrValidation)
		}
		pem := strings.TrimSpace(in.PrivateKeyPEM)
		if pem == "" || len(pem) > MaxPrivateKeyLength || !strings.Contains(pem, "BEGIN") || !strings.Contains(pem, "PRIVATE KEY") {
			return ConnectionCredential{}, fmt.Errorf("%w: valid RSA private_key_pem is required for github_app_installation", ErrValidation)
		}
		return ConnectionCredential{
			AuthType:       AuthTypeGitHubAppInstallation,
			PrivateKeyPEM:  pem,
			AppID:          *in.AppID,
			InstallationID: *in.InstallationID,
		}, nil
	default:
		return ConnectionCredential{}, fmt.Errorf("%w: auth_type must be fine_grained_pat or github_app_installation", ErrValidation)
	}
}
