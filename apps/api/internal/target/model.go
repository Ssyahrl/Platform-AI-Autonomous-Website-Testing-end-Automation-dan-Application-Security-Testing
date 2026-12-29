// Package target implements the SENTRIQ project target domain model, SSRF-backed
// configuration & connectivity validation, AES-256-GCM credential encryption,
// PostgreSQL persistence, and transactional audit logging.
package target

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
)

const (
	// TypeWebURL represents an HTTP/HTTPS web application target.
	TypeWebURL = "web_url"
	// TypeGitHubRepo represents a GitHub HTTPS repository target.
	TypeGitHubRepo = "github_repo"

	// AuthStatusDeclaredAuthorized marks a target explicitly declared authorized by the QA engineer.
	AuthStatusDeclaredAuthorized = "declared_authorized"
	// AuthStatusVerified marks a target whose authorization was explicitly verified (migration 00017).
	AuthStatusVerified = "verified"
	// AuthStatusPendingVerification marks a target pending authorization verification.
	AuthStatusPendingVerification = "pending_verification"
	// AuthStatusRevoked marks a target whose testing authorization has been revoked.
	AuthStatusRevoked = "revoked"

	// ValidationPending marks a target whose connectivity has not been validated yet.
	ValidationPending = "pending"
	// ValidationValid marks a target whose configuration/SSRF rules are valid.
	ValidationValid = "valid"
	// ValidationInvalid marks a target whose configuration or SSRF validation failed.
	ValidationInvalid = "invalid"

	// ConnectivityReachable indicates an outbound SafeHTTPClient probe reached the target.
	ConnectivityReachable = "reachable"
	// ConnectivityUnreachable indicates the target could not be reached during a connectivity probe.
	ConnectivityUnreachable = "unreachable"
	// ConnectivityNotChecked indicates no outbound connectivity probe has been executed yet.
	ConnectivityNotChecked = "not_checked"

	// AuthConfigBearer selects bearer token authentication for a web target.
	AuthConfigBearer = "bearer"
	// AuthConfigBasic selects HTTP basic authentication for a web target.
	AuthConfigBasic = "basic"
	// AuthConfigCookie selects cookie-based authentication for a web target.
	AuthConfigCookie = "cookie"
	// AuthConfigFormLogin selects form-based login credentials for a web target.
	AuthConfigFormLogin = "form_login"
	// AuthConfigGitHubPATRO selects a read-only GitHub PAT for a github_repo target.
	AuthConfigGitHubPATRO = "github_pat_ro"

	// MinNameLength is the minimum trimmed character length for target names.
	MinNameLength = 2
	// MaxNameLength is the maximum character length for target names.
	MaxNameLength = 150
	// MaxAuthorizationNoteLength is the maximum length for authorization_note.
	MaxAuthorizationNoteLength = 1000
	// MaxDefaultBranchLength is the maximum length for github_repo default_branch.
	MaxDefaultBranchLength = 120
	// MaxAuthTokenLength bounds credential token length to prevent oversized vault payloads.
	MaxAuthTokenLength = 4096
	// MaxAuthUsernameLength bounds credential username length.
	MaxAuthUsernameLength = 255
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to a constructor.
	ErrNilDB = errors.New("target: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied to a transactional repository method.
	ErrNilTx = errors.New("target: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service was supplied.
	ErrNilAuditService = errors.New("target: audit service must not be nil")
	// ErrNilVault indicates a nil Credential Vault was supplied.
	ErrNilVault = errors.New("target: credential vault must not be nil")
	// ErrValidation indicates request input failed syntactic/structural validation (HTTP 400).
	ErrValidation = errors.New("target: validation failed")
	// ErrPolicyRejected indicates target failed SSRF, private lab, or domain policy (HTTP 422).
	ErrPolicyRejected = errors.New("target: policy validation rejected target")
	// ErrNotFound indicates the project or target does not exist (HTTP 404).
	ErrNotFound = errors.New("target: resource not found")
	// ErrForbidden indicates the caller does not own the project/target (HTTP 403).
	ErrForbidden = errors.New("target: caller does not own target")
	// ErrDuplicateTarget indicates a target with the same name or canonical URL already exists in the project (HTTP 409).
	ErrDuplicateTarget = errors.New("target: duplicate target in project")
	// ErrProjectArchived indicates targets cannot be created, edited, or deleted inside an archived project (HTTP 409).
	ErrProjectArchived = errors.New("target: archived project cannot be modified")
	// ErrTargetRunning indicates target deletion was blocked by an active execution (HTTP 409).
	ErrTargetRunning = errors.New("target: target has active running executions")
)

// PolicyRejection wraps a structured, secret-free domain/SSRF rejection reason.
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

// Unwrap allows errors.Is(err, ErrPolicyRejected).
func (p *PolicyRejection) Unwrap() error {
	return ErrPolicyRejected
}

// AuthConfigInput holds sensitive authentication material for a target.
// It is encrypted via AES-256-GCM immediately and never returned in API responses or logs.
type AuthConfigInput struct {
	Type     string  `json:"type"`
	Token    string  `json:"token"` // #nosec G117 -- transient input encrypted into Vault immediately
	Username *string `json:"username,omitempty"`
}

// String prevents accidental secret leakage when formatted.
func (a AuthConfigInput) String() string {
	return fmt.Sprintf("AuthConfigInput{type:%s,token:[REDACTED]}", a.Type)
}

// GoString prevents accidental secret leakage with %#v.
func (a AuthConfigInput) GoString() string {
	return a.String()
}

// Target represents a project_targets row persisted in PostgreSQL.
type Target struct {
	ID                  string             `json:"id"`
	ProjectID           string             `json:"project_id"`
	TargetType          string             `json:"target_type"`
	Name                string             `json:"name"`
	WebURL              *string            `json:"web_url"`
	RepoURL             *string            `json:"repo_url"`
	DefaultBranch       *string            `json:"default_branch"`
	AuthorizationStatus string             `json:"authorization_status"`
	AuthorizationNote   string             `json:"authorization_note"`
	AuthConfigEncrypted []byte             `json:"-"`
	AuthConfigNonce     []byte             `json:"-"`
	HasAuthConfig       bool               `json:"has_auth_config"`
	IsPrivateLab        bool               `json:"is_private_lab"`
	PrivateLabEndpoints []ssrf.LabEndpoint `json:"private_lab_endpoints"`
	ValidationStatus    string             `json:"validation_status"`
	LastValidatedAt     *time.Time         `json:"last_validated_at"`
	CreatedAt           time.Time          `json:"created_at"`
	UpdatedAt           time.Time          `json:"updated_at"`
}

// CreateInput holds parameters for creating a target in a project.
type CreateInput struct {
	TargetType          string
	Name                string
	WebURL              *string
	RepoURL             *string
	DefaultBranch       *string
	AuthorizationStatus string
	AuthorizationNote   string
	IsPrivateLab        bool
	PrivateLabEndpoints []ssrf.LabEndpoint
	AuthConfig          *AuthConfigInput
}

// UpdateInput holds partial update fields for an existing target.
type UpdateInput struct {
	Name                *string
	WebURL              *string
	RepoURL             *string
	DefaultBranch       *string
	AuthorizationStatus *string
	AuthorizationNote   *string
	IsPrivateLab        *bool
	PrivateLabEndpoints *[]ssrf.LabEndpoint
	AuthConfig          *AuthConfigInput
}

// UpdateResult bundles the updated target and any invalidated approval IDs.
type UpdateResult struct {
	Target                 Target   `json:"target"`
	InvalidatedApprovalIDs []string `json:"invalidated_approval_ids"`
}

// ValidationResult describes the outcome of POST /targets/{targetId}/validate.
type ValidationResult struct {
	TargetID         string         `json:"target_id"`
	ValidationStatus string         `json:"validation_status"`
	Details          map[string]any `json:"details,omitempty"`
	CheckedAt        time.Time      `json:"checked_at"`
}

// ActorContext captures the authenticated caller and optional client IP for audit logging.
type ActorContext struct {
	UserID  string
	ActorIP *string
}

// IsValidTargetType checks whether t is a supported target_type enum value.
func IsValidTargetType(t string) bool {
	return t == TypeWebURL || t == TypeGitHubRepo
}

// IsValidAuthorizationStatus checks whether s is a valid authorization_status enum value.
func IsValidAuthorizationStatus(s string) bool {
	return s == AuthStatusDeclaredAuthorized || s == AuthStatusVerified || s == AuthStatusPendingVerification || s == AuthStatusRevoked
}

// IsValidAuthConfigType checks whether t is a supported AuthConfigInput type.
func IsValidAuthConfigType(t string) bool {
	switch t {
	case AuthConfigBearer, AuthConfigBasic, AuthConfigCookie, AuthConfigFormLogin, AuthConfigGitHubPATRO:
		return true
	default:
		return false
	}
}

// NormalizeTargetName validates and trims a target display name (2..150 chars, no control chars).
func NormalizeTargetName(raw string) (string, error) {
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
	if n < MinNameLength || n > MaxNameLength {
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeAuthorizationNote validates authorization_note (0..1000 chars, no NUL/unsafe control chars).
func NormalizeAuthorizationNote(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", ErrValidation
	}
	for _, r := range trimmed {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "", ErrValidation
		}
	}
	if utf8.RuneCountInString(trimmed) > MaxAuthorizationNoteLength {
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeDefaultBranch validates an optional Git branch name.
func NormalizeDefaultBranch(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, nil
	}
	if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) > MaxDefaultBranchLength {
		return nil, ErrValidation
	}
	if strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, " \t\n\r\x00~^:?*[\\") {
		return nil, ErrValidation
	}
	return &trimmed, nil
}

// ValidateAndEncodeAuthConfig validates auth_config compatibility with targetType and marshals canonical JSON.
func ValidateAndEncodeAuthConfig(targetType string, cfg *AuthConfigInput) ([]byte, error) {
	if cfg == nil {
		return nil, nil
	}
	typ := strings.TrimSpace(cfg.Type)
	if !IsValidAuthConfigType(typ) {
		return nil, ErrValidation
	}
	if targetType == TypeGitHubRepo && typ != AuthConfigGitHubPATRO && typ != AuthConfigBearer {
		return nil, ErrValidation
	}
	if targetType == TypeWebURL && typ == AuthConfigGitHubPATRO {
		return nil, ErrValidation
	}
	if cfg.Token == "" || !utf8.ValidString(cfg.Token) || strings.ContainsRune(cfg.Token, 0) {
		return nil, ErrValidation
	}
	if utf8.RuneCountInString(cfg.Token) > MaxAuthTokenLength {
		return nil, ErrValidation
	}

	var normUsername *string
	if cfg.Username != nil {
		u := strings.TrimSpace(*cfg.Username)
		if u != "" {
			if !utf8.ValidString(u) || strings.ContainsRune(u, 0) || utf8.RuneCountInString(u) > MaxAuthUsernameLength {
				return nil, ErrValidation
			}
			normUsername = &u
		}
	}
	if (typ == AuthConfigBasic || typ == AuthConfigFormLogin) && normUsername == nil {
		return nil, ErrValidation
	}

	payload := struct {
		Type     string  `json:"type"`
		Token    string  `json:"token"`
		Username *string `json:"username,omitempty"`
	}{
		Type:     typ,
		Token:    cfg.Token,
		Username: normUsername,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal auth_config: %w", err)
	}
	return encoded, nil
}

// NewRandomUUIDv4 generates a canonical lowercase RFC 4122 v4 UUID using crypto/rand.
func NewRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid v4: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// NormalizeCreateInput verifies non-SSRF syntactic inputs and normalizes fields.
func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	if !IsValidTargetType(in.TargetType) {
		return CreateInput{}, ErrValidation
	}
	if !IsValidAuthorizationStatus(in.AuthorizationStatus) {
		return CreateInput{}, ErrValidation
	}
	name, err := NormalizeTargetName(in.Name)
	if err != nil {
		return CreateInput{}, err
	}
	note, err := NormalizeAuthorizationNote(in.AuthorizationNote)
	if err != nil {
		return CreateInput{}, err
	}
	branch, err := NormalizeDefaultBranch(in.DefaultBranch)
	if err != nil {
		return CreateInput{}, err
	}

	out := CreateInput{
		TargetType:          in.TargetType,
		Name:                name,
		AuthorizationStatus: in.AuthorizationStatus,
		AuthorizationNote:   note,
		IsPrivateLab:        in.IsPrivateLab,
		PrivateLabEndpoints: append([]ssrf.LabEndpoint(nil), in.PrivateLabEndpoints...),
		AuthConfig:          in.AuthConfig,
	}

	switch in.TargetType {
	case TypeWebURL:
		if in.WebURL == nil || strings.TrimSpace(*in.WebURL) == "" || in.RepoURL != nil || branch != nil {
			return CreateInput{}, ErrValidation
		}
		trimmed := strings.TrimSpace(*in.WebURL)
		out.WebURL = &trimmed
	case TypeGitHubRepo:
		if in.RepoURL == nil || strings.TrimSpace(*in.RepoURL) == "" || in.WebURL != nil {
			return CreateInput{}, ErrValidation
		}
		trimmed := strings.TrimSpace(*in.RepoURL)
		out.RepoURL = &trimmed
		out.DefaultBranch = branch
	}

	if len(out.PrivateLabEndpoints) > 0 && !out.IsPrivateLab {
		return CreateInput{}, ErrValidation
	}
	if !project.ValidateStatus(project.StatusActive) {
		return CreateInput{}, ErrValidation
	}

	return out, nil
}
