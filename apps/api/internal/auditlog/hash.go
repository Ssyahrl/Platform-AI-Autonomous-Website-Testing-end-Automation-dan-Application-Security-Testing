package auditlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const utcMicroTimestampLayout = "2006-01-02T15:04:05.000000Z"

// FormatTimestampUTC formats t as an ISO-8601 / RFC3339 UTC timestamp with fixed
// 6-digit microsecond precision matching PostgreSQL TIMESTAMPTZ resolution.
func FormatTimestampUTC(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(utcMicroTimestampLayout)
}

// IsValidSHA256Hex reports whether s is a 64-character lowercase hexadecimal SHA-256 string.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexDigit(s[i]) {
			return false
		}
	}
	return true
}

func isLowerHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

// CanonicalizeMetadata serializes metadata into deterministic canonical JSON
// (RFC 8785 / JCS style: sorted object keys, normalized numbers, UTF-8 strings
// without HTML escaping, and no insignificant whitespace). A nil map serializes
// as "{}".
func CanonicalizeMetadata(metadata map[string]any) ([]byte, error) {
	b, _, err := canonicalizeMetadataWithMap(metadata)
	return b, err
}

func canonicalizeMetadataWithMap(metadata map[string]any) ([]byte, map[string]any, error) {
	if len(metadata) == 0 {
		return []byte("{}"), map[string]any{}, nil
	}

	raw, err := marshalNoEscapeHTML(metadata)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal metadata: %w", err)
	}

	return canonicalizeRawJSONObject(raw)
}

func canonicalizeRawJSONObject(raw []byte) ([]byte, map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []byte("{}"), map[string]any{}, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return nil, nil, fmt.Errorf("decode metadata JSON: %w", err)
	}
	if dec.More() {
		return nil, nil, errors.New("trailing data in metadata JSON")
	}

	obj, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, errors.New("metadata must be a JSON object")
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, obj); err != nil {
		return nil, nil, err
	}

	// Decode normalized map for consistent in-memory representation on Entry.Metadata.
	normDec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	var normMap map[string]any
	if err := normDec.Decode(&normMap); err != nil {
		return nil, nil, fmt.Errorf("decode canonical metadata: %w", err)
	}
	if normMap == nil {
		normMap = map[string]any{}
	}

	return buf.Bytes(), normMap, nil
}

// BuildHashPreimage constructs the unambiguous canonical JSON array preimage
// hashed with SHA-256 to form entry_hash.
func BuildHashPreimage(
	prevHash *string,
	actorID *string,
	actorIP *string,
	eventType string,
	entityType string,
	entityID string,
	projectID *string,
	canonicalMetadata []byte,
	createdAt time.Time,
) ([]byte, error) {
	if prevHash != nil && !IsValidSHA256Hex(*prevHash) {
		return nil, fmt.Errorf("%w: prev_hash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	if len(canonicalMetadata) == 0 {
		canonicalMetadata = []byte("{}")
	}

	var buf bytes.Buffer
	buf.WriteByte('[')

	if err := writeJSONString(&buf, HashFormatVersion); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeOptionalJSONString(&buf, prevHash); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeOptionalJSONString(&buf, actorID); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeOptionalJSONString(&buf, actorIP); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeJSONString(&buf, eventType); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeJSONString(&buf, entityType); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeJSONString(&buf, entityID); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	if err := writeOptionalJSONString(&buf, projectID); err != nil {
		return nil, err
	}
	buf.WriteByte(',')
	buf.Write(canonicalMetadata)
	buf.WriteByte(',')
	if err := writeJSONString(&buf, FormatTimestampUTC(createdAt)); err != nil {
		return nil, err
	}

	buf.WriteByte(']')
	return buf.Bytes(), nil
}

// ComputeEntryHash computes the 64-character lowercase hexadecimal SHA-256
// entry_hash for an audit record.
func ComputeEntryHash(
	prevHash *string,
	actorID *string,
	actorIP *string,
	eventType string,
	entityType string,
	entityID string,
	projectID *string,
	metadata map[string]any,
	createdAt time.Time,
) (string, error) {
	canonicalMeta, err := CanonicalizeMetadata(metadata)
	if err != nil {
		return "", err
	}
	return computeEntryHashWithCanonicalMeta(
		prevHash,
		actorID,
		actorIP,
		eventType,
		entityType,
		entityID,
		projectID,
		canonicalMeta,
		createdAt,
	)
}

func computeEntryHashWithCanonicalMeta(
	prevHash *string,
	actorID *string,
	actorIP *string,
	eventType string,
	entityType string,
	entityID string,
	projectID *string,
	canonicalMeta []byte,
	createdAt time.Time,
) (string, error) {
	preimage, err := BuildHashPreimage(
		prevHash,
		actorID,
		actorIP,
		eventType,
		entityType,
		entityID,
		projectID,
		canonicalMeta,
		createdAt,
	)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(preimage)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyEntries validates sequential ID ordering, genesis prev_hash, prev_hash
// linkage without forks, 64-hex digest formatting, and recomputed SHA-256
// entry_hash integrity across an ordered slice of audit log entries.
func VerifyEntries(entries []Entry) error {
	var prev Entry
	for i, e := range entries {
		if !IsValidSHA256Hex(e.EntryHash) {
			return fmt.Errorf("%w: entry id=%d index=%d has invalid entry_hash format %q", ErrChainIntegrity, e.ID, i, e.EntryHash)
		}

		if i == 0 {
			if e.PrevHash != nil {
				return fmt.Errorf("%w: genesis entry id=%d must have nil prev_hash, got %q", ErrChainIntegrity, e.ID, *e.PrevHash)
			}
		} else {
			if e.ID <= prev.ID {
				return fmt.Errorf("%w: non-monotonic id sequence at index=%d (id=%d after id=%d)", ErrChainIntegrity, i, e.ID, prev.ID)
			}
			if e.PrevHash == nil {
				return fmt.Errorf("%w: entry id=%d index=%d has nil prev_hash (expected %s)", ErrChainIntegrity, e.ID, i, prev.EntryHash)
			}
			if *e.PrevHash != prev.EntryHash {
				return fmt.Errorf("%w: broken chain at entry id=%d index=%d: prev_hash=%s != prior entry_hash=%s", ErrChainIntegrity, e.ID, i, *e.PrevHash, prev.EntryHash)
			}
		}

		expected, err := ComputeEntryHash(
			e.PrevHash,
			e.ActorID,
			e.ActorIP,
			e.EventType,
			e.EntityType,
			e.EntityID,
			e.ProjectID,
			e.Metadata,
			e.CreatedAt,
		)
		if err != nil {
			return fmt.Errorf("%w: recompute hash for entry id=%d: %v", ErrChainIntegrity, e.ID, err)
		}
		if expected != e.EntryHash {
			return fmt.Errorf("%w: hash mismatch at entry id=%d: stored=%s recomputed=%s", ErrChainIntegrity, e.ID, e.EntryHash, expected)
		}
		prev = e
	}
	return nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		return writeJSONString(buf, val)
	case json.Number:
		numStr, err := canonicalizeJSONNumber(val)
		if err != nil {
			return err
		}
		buf.WriteString(numStr)
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJSONString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
}

func canonicalizeJSONNumber(n json.Number) (string, error) {
	raw := n.String()
	if !strings.ContainsAny(raw, ".eE") {
		if i, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return strconv.FormatInt(i, 10), nil
		}
		if u, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return strconv.FormatUint(u, 10), nil
		}
	}

	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return "", fmt.Errorf("invalid JSON number %q: %w", raw, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite JSON number %q is not allowed", raw)
	}
	if f == 0 {
		return "0", nil
	}

	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	formatted := strconv.FormatFloat(f, 'e', -1, 64)
	// Strip leading zero on two-digit exponents to match RFC 8785 / ECMAScript (e.g. e+21, e-07 -> e-7).
	if idx := strings.IndexByte(formatted, 'e'); idx != -1 && idx+2 < len(formatted) {
		sign := formatted[idx+1]
		expDigits := strings.TrimLeft(formatted[idx+2:], "0")
		if expDigits == "" {
			expDigits = "0"
		}
		formatted = formatted[:idx+1] + string(sign) + expDigits
	}
	return formatted, nil
}

func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	minLen := len(ua)
	if len(ub) < minLen {
		minLen = len(ub)
	}
	for i := 0; i < minLen; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func writeOptionalJSONString(buf *bytes.Buffer, v *string) error {
	if v == nil {
		buf.WriteString("null")
		return nil
	}
	return writeJSONString(buf, *v)
}

func writeJSONString(buf *bytes.Buffer, s string) error {
	b, err := marshalNoEscapeHTML(s)
	if err != nil {
		return err
	}
	buf.Write(b)
	return nil
}

func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	// json.Encoder appends a trailing newline; strip it.
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}
