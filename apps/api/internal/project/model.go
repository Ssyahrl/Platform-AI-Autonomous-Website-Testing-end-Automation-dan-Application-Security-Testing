// Package project implements the SENTRIQ project domain model, PostgreSQL
// repository, and transactional service with ownership isolation and audit
// trail recording.
package project

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// StatusActive represents an active SENTRIQ project.
	StatusActive = "active"
	// StatusArchived represents an archived SENTRIQ project.
	StatusArchived = "archived"

	// MinNameLength is the minimum trimmed character length for project names.
	MinNameLength = 3
	// MaxNameLength is the maximum character length for project names.
	MaxNameLength = 150
	// MaxDescriptionLength is the maximum character length for project descriptions.
	MaxDescriptionLength = 2000

	// DefaultPage is the 1-based default page index for project listing.
	DefaultPage = 1
	// DefaultLimit is the default page size for project listing.
	DefaultLimit = 20
	// MaxLimit is the maximum permitted page size for project listing.
	MaxLimit = 100
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to a constructor.
	ErrNilDB = errors.New("project: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied to a transactional repository method.
	ErrNilTx = errors.New("project: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service was supplied.
	ErrNilAuditService = errors.New("project: audit service must not be nil")
	// ErrValidation indicates request or filter input failed domain validation.
	ErrValidation = errors.New("project: validation failed")
	// ErrNotFound indicates the requested project does not exist.
	ErrNotFound = errors.New("project: resource not found")
	// ErrForbidden indicates the authenticated caller does not own the project.
	ErrForbidden = errors.New("project: caller does not own project")
	// ErrDuplicateName indicates the caller already owns a project with the same name.
	ErrDuplicateName = errors.New("project: duplicate project name for owner")
	// ErrArchived indicates a project cannot be mutated because it is archived.
	ErrArchived = errors.New("project: archived project cannot be modified")
)

// Project represents a SENTRIQ project persisted in PostgreSQL.
type Project struct {
	ID          string     `json:"id"`
	CreatedBy   string     `json:"created_by"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Status      string     `json:"status"`
	ArchivedAt  *time.Time `json:"archived_at"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// Detail extends Project with summary counts returned by GET /projects/{projectId}.
type Detail struct {
	Project
	TargetsCount             int `json:"targets_count"`
	TestPlansCount           int `json:"test_plans_count"`
	OpenDefectsCount         int `json:"open_defects_count"`
	OpenVulnerabilitiesCount int `json:"open_vulnerabilities_count"`
}

// CreateInput holds normalized inputs for creating a project.
type CreateInput struct {
	Name        string
	Description string
}

// UpdateInput holds optional fields for patching an existing project.
type UpdateInput struct {
	Name        *string
	Description *string
}

// ListFilter configures pagination and optional status filtering for List.
type ListFilter struct {
	Status *string
	Page   int
	Limit  int
}

// Pagination holds pagination metadata matching OpenAPI PaginationMeta.
type Pagination struct {
	Page       int `json:"page"`
	Limit      int `json:"limit"`
	TotalItems int `json:"total_items"`
	TotalPages int `json:"total_pages"`
}

// ListResult holds a page of projects and pagination metadata.
type ListResult struct {
	Items      []Project  `json:"items"`
	Pagination Pagination `json:"pagination"`
}

// ActorContext captures the authenticated caller and optional client IP for audit logging.
type ActorContext struct {
	UserID  string
	ActorIP *string
}

// IsValidUUID reports whether raw is a canonical 36-character hex UUID string (8-4-4-4-12).
func IsValidUUID(raw string) bool {
	if len(raw) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := raw[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// NormalizeUUID trims and lowercases a UUID after checking canonical syntax.
func NormalizeUUID(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if !IsValidUUID(trimmed) {
		return "", false
	}
	return strings.ToLower(trimmed), true
}

// ValidateStatus reports whether status is a valid project lifecycle status.
func ValidateStatus(status string) bool {
	return status == StatusActive || status == StatusArchived
}

// NormalizeName trims and validates a project name according to OpenAPI bounds (3..150 chars).
func NormalizeName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", ErrValidation
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", ErrValidation
		}
	}
	length := utf8.RuneCountInString(trimmed)
	if length < MinNameLength || length > MaxNameLength {
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeDescription validates a project description according to OpenAPI bounds (0..2000 chars).
func NormalizeDescription(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrValidation
	}
	for _, r := range raw {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "", ErrValidation
		}
	}
	if utf8.RuneCountInString(raw) > MaxDescriptionLength {
		return "", ErrValidation
	}
	return raw, nil
}

// NormalizeCreateInput validates and normalizes CreateInput.
func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	name, err := NormalizeName(in.Name)
	if err != nil {
		return CreateInput{}, err
	}
	desc, err := NormalizeDescription(in.Description)
	if err != nil {
		return CreateInput{}, err
	}
	return CreateInput{
		Name:        name,
		Description: desc,
	}, nil
}

// NormalizeUpdateInput validates and normalizes UpdateInput, requiring at least one field.
func NormalizeUpdateInput(in UpdateInput) (UpdateInput, error) {
	if in.Name == nil && in.Description == nil {
		return UpdateInput{}, ErrValidation
	}
	var out UpdateInput
	if in.Name != nil {
		name, err := NormalizeName(*in.Name)
		if err != nil {
			return UpdateInput{}, err
		}
		out.Name = &name
	}
	if in.Description != nil {
		desc, err := NormalizeDescription(*in.Description)
		if err != nil {
			return UpdateInput{}, err
		}
		out.Description = &desc
	}
	return out, nil
}

// NormalizeListFilter validates and fills defaults on a ListFilter.
func NormalizeListFilter(in ListFilter) (ListFilter, error) {
	out := ListFilter{
		Page:  in.Page,
		Limit: in.Limit,
	}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return ListFilter{}, ErrValidation
	}
	if in.Status != nil {
		status := strings.TrimSpace(*in.Status)
		if !ValidateStatus(status) {
			return ListFilter{}, ErrValidation
		}
		out.Status = &status
	}
	return out, nil
}
