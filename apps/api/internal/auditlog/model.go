// Package auditlog implements SENTRIQ's append-only, tamper-evident PostgreSQL
// audit logging service using a serialized SHA-256 hash chain.
//
// Hash Chain Specification (sentriq.audit.v1):
//   - Write concurrency is serialized within each PostgreSQL transaction via
//     pg_advisory_xact_lock so concurrent writers never fork prev_hash.
//   - Record ordering is determined strictly by the monotonic BIGSERIAL primary
//     key (id), never by wall-clock timestamps alone.
//   - Metadata is normalized into RFC 8785 / JCS-style canonical JSON (sorted
//     object keys, no insignificant whitespace, UTF-8 without HTML escaping).
//   - Timestamps are normalized to UTC microsecond precision matching PostgreSQL
//     TIMESTAMPTZ resolution ("2006-01-02T15:04:05.000000Z").
//   - Each entry_hash is the lowercase 64-character hex SHA-256 digest of the
//     canonical JSON array preimage:
//     ["sentriq.audit.v1", prev_hash|null, actor_id|null, actor_ip|null,
//     event_type, entity_type, entity_id, project_id|null,
//     canonical_metadata_object, created_at_utc_micro]
package auditlog

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	// HashFormatVersion identifies the deterministic preimage layout for entry_hash.
	HashFormatVersion = "sentriq.audit.v1"

	// DefaultPage is the 1-based default page index for List queries.
	DefaultPage = 1
	// DefaultLimit is the default page size for List queries (matches OpenAPI LimitParam).
	DefaultLimit = 20
	// MaxLimit is the maximum permitted page size for List queries.
	MaxLimit = 100

	maxEventTypeLen  = 80
	maxEntityTypeLen = 40
	maxEntityIDLen   = 64
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to a constructor.
	ErrNilDB = errors.New("auditlog: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied to RecordTx.
	ErrNilTx = errors.New("auditlog: transaction handle must not be nil")
	// ErrInvalidInput indicates an EntryInput or Filter failed validation.
	ErrInvalidInput = errors.New("auditlog: invalid input")
	// ErrChainIntegrity indicates hash-chain verification detected tampering or a broken link.
	ErrChainIntegrity = errors.New("auditlog: hash chain integrity check failed")
)

// Entry represents an immutable audit log row persisted in PostgreSQL.
type Entry struct {
	ID         int64          `json:"id"`
	ActorID    *string        `json:"actor_id"`
	ActorIP    *string        `json:"actor_ip"`
	EventType  string         `json:"event_type"`
	EntityType string         `json:"entity_type"`
	EntityID   string         `json:"entity_id"`
	ProjectID  *string        `json:"project_id"`
	Metadata   map[string]any `json:"metadata"`
	PrevHash   *string        `json:"prev_hash"`
	EntryHash  string         `json:"entry_hash"`
	CreatedAt  time.Time      `json:"created_at"`
}

// EntryInput holds parameters required to append a new immutable audit log record.
type EntryInput struct {
	ActorID    *string
	ActorIP    *string
	EventType  string
	EntityType string
	EntityID   string
	ProjectID  *string
	Metadata   map[string]any
	// CreatedAt is optional; when zero, the current UTC time truncated to
	// microseconds is assigned automatically.
	CreatedAt time.Time
}

// Filter defines query and pagination criteria for listing audit log entries.
type Filter struct {
	ProjectID  *string
	ActorID    *string
	EventType  *string
	EntityType *string
	EntityID   *string
	From       *time.Time
	To         *time.Time
	Page       int
	Limit      int
}

// Pagination holds pagination metadata aligned with OpenAPI PaginationMeta.
type Pagination struct {
	Page       int `json:"page"`
	Limit      int `json:"limit"`
	TotalItems int `json:"total_items"`
	TotalPages int `json:"total_pages"`
}

// ListResult contains a page of audit log entries and pagination metadata.
type ListResult struct {
	Items      []Entry    `json:"items"`
	Pagination Pagination `json:"pagination"`
}

type normalizedEntryInput struct {
	actorID       *string
	actorIP       *string
	eventType     string
	entityType    string
	entityID      string
	projectID     *string
	metadata      map[string]any
	canonicalMeta []byte
	createdAt     time.Time
}

func normalizeEntryInput(in EntryInput) (normalizedEntryInput, error) {
	eventType := strings.TrimSpace(in.EventType)
	if eventType == "" || len(eventType) > maxEventTypeLen {
		return normalizedEntryInput{}, fmt.Errorf("%w: event_type must be 1..%d characters", ErrInvalidInput, maxEventTypeLen)
	}

	entityType := strings.TrimSpace(in.EntityType)
	if entityType == "" || len(entityType) > maxEntityTypeLen {
		return normalizedEntryInput{}, fmt.Errorf("%w: entity_type must be 1..%d characters", ErrInvalidInput, maxEntityTypeLen)
	}

	entityID := strings.TrimSpace(in.EntityID)
	if entityID == "" || len(entityID) > maxEntityIDLen {
		return normalizedEntryInput{}, fmt.Errorf("%w: entity_id must be 1..%d characters", ErrInvalidInput, maxEntityIDLen)
	}

	actorID, err := normalizeOptionalUUID("actor_id", in.ActorID)
	if err != nil {
		return normalizedEntryInput{}, err
	}

	projectID, err := normalizeOptionalUUID("project_id", in.ProjectID)
	if err != nil {
		return normalizedEntryInput{}, err
	}

	actorIP, err := normalizeOptionalIP(in.ActorIP)
	if err != nil {
		return normalizedEntryInput{}, err
	}

	canonicalBytes, normalizedMap, err := canonicalizeMetadataWithMap(in.Metadata)
	if err != nil {
		return normalizedEntryInput{}, fmt.Errorf("%w: metadata: %v", ErrInvalidInput, err)
	}

	createdAt := in.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	createdAt = createdAt.UTC().Truncate(time.Microsecond)

	return normalizedEntryInput{
		actorID:       actorID,
		actorIP:       actorIP,
		eventType:     eventType,
		entityType:    entityType,
		entityID:      entityID,
		projectID:     projectID,
		metadata:      normalizedMap,
		canonicalMeta: canonicalBytes,
		createdAt:     createdAt,
	}, nil
}

func normalizeFilter(f Filter) (Filter, error) {
	out := Filter{
		Page:  f.Page,
		Limit: f.Limit,
	}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Page < 1 {
		return Filter{}, fmt.Errorf("%w: page must be >= 1", ErrInvalidInput)
	}

	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Limit < 1 || out.Limit > MaxLimit {
		return Filter{}, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxLimit)
	}

	var err error
	if out.ProjectID, err = normalizeOptionalUUID("project_id", f.ProjectID); err != nil {
		return Filter{}, err
	}
	if out.ActorID, err = normalizeOptionalUUID("actor_id", f.ActorID); err != nil {
		return Filter{}, err
	}
	out.EventType = normalizeOptionalString(f.EventType)
	out.EntityType = normalizeOptionalString(f.EntityType)
	out.EntityID = normalizeOptionalString(f.EntityID)

	if f.From != nil {
		u := f.From.UTC().Truncate(time.Microsecond)
		out.From = &u
	}
	if f.To != nil {
		u := f.To.UTC().Truncate(time.Microsecond)
		out.To = &u
	}
	if out.From != nil && out.To != nil && out.From.After(*out.To) {
		return Filter{}, fmt.Errorf("%w: 'from' timestamp must not be after 'to' timestamp", ErrInvalidInput)
	}

	return out, nil
}

func normalizeOptionalString(v *string) *string {
	if v == nil {
		return nil
	}
	s := strings.TrimSpace(*v)
	if s == "" {
		return nil
	}
	return &s
}

func normalizeOptionalUUID(field string, v *string) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s := strings.ToLower(strings.TrimSpace(*v))
	if s == "" {
		return nil, nil
	}
	if !isCanonicalUUID(s) {
		return nil, fmt.Errorf("%w: %s %q is not a valid UUID", ErrInvalidInput, field, *v)
	}
	return &s, nil
}

func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isLowerHexDigit(s[i]) {
				return false
			}
		}
	}
	return true
}

func normalizeOptionalIP(v *string) (*string, error) {
	if v == nil {
		return nil, nil
	}
	raw := strings.TrimSpace(*v)
	if raw == "" {
		return nil, nil
	}

	candidate := raw
	if host, _, err := net.SplitHostPort(raw); err == nil {
		candidate = host
	}

	addr, err := netip.ParseAddr(candidate)
	if err != nil {
		return nil, fmt.Errorf("%w: actor_ip %q is not a valid IP address", ErrInvalidInput, *v)
	}
	canonical := addr.Unmap().String()
	return &canonical, nil
}
