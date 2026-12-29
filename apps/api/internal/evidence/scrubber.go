package evidence

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	redactedValue              = "[REDACTED]"
	redactedPrivateKeyValue    = "[REDACTED_PRIVATE_KEY]"
	maxDOMPendingTagBytes      = 256 << 10
	maxNameValueElemBytes      = 256 << 10
	maxDeferredScalarBytes     = 64 << 10
	maxHARBase64EncodedBytes   = 4 << 20
	maxHARObjectDeferredBytes  = 4 << 20
	maxHARBase64AggregateBytes = 16 << 20
	maxLogLineSegmentBytes     = 1 << 20
	traceSniffPeekBytes        = 512
)

type harBase64Budget struct {
	remaining int64
}

func newHARBase64Budget() *harBase64Budget {
	return &harBase64Budget{remaining: maxHARBase64AggregateBytes}
}

func (b *harBase64Budget) charge(n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	if n > b.remaining {
		return fmt.Errorf("%w: aggregate HAR base64 budget (%d bytes) exceeded", ErrScrubFailed, maxHARBase64AggregateBytes)
	}
	b.remaining -= n
	return nil
}

var (
	// ErrScrubFailed indicates deterministic sanitization could not safely process an artifact.
	ErrScrubFailed = errors.New("evidence: artifact redaction failed")

	sensitiveKeyExactSet = map[string]struct{}{
		"authorization":              {},
		"proxy_authorization":        {},
		"x_forwarded_authorization":  {},
		"www_authenticate":           {},
		"sec_websocket_key":          {},
		"cookie":                     {},
		"set_cookie":                 {},
		"set_cookie2":                {},
		"x_api_key":                  {},
		"x_auth_token":               {},
		"x_auth_user":                {},
		"x_csrf_token":               {},
		"x_xsrf_token":               {},
		"x_session_token":            {},
		"x_amz_security_token":       {},
		"x_amz_signature":            {},
		"x_amz_credential":           {},
		"aws_secret_access_key":      {},
		"awsaccesskeyid":             {},
		"api_key":                    {},
		"apikey":                     {},
		"password":                   {},
		"passwd":                     {},
		"pwd":                        {},
		"passphrase":                 {},
		"sslpassword":                {},
		"secret":                     {},
		"client_secret":              {},
		"private_key":                {},
		"access_token":               {},
		"refresh_token":              {},
		"id_token":                   {},
		"auth_token":                 {},
		"oauth_token":                {},
		"oauth_verifier":             {},
		"session_id":                 {},
		"sessionid":                  {},
		"token":                      {},
		"bearer":                     {},
		"basic":                      {},
		"jwt":                        {},
		"csrf_token":                 {},
		"xsrf_token":                 {},
		"_csrf":                      {},
		"authenticity_token":         {},
		"__requestverificationtoken": {},
		"session":                    {},
		"sid":                        {},
		"connect_sid":                {},
		"jsessionid":                 {},
		"phpsessid":                  {},
	}

	pemPrivateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemPrivateKeyStartRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pemPrivateKeyEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	authSchemeHeaderRe = regexp.MustCompile(`(?im)\b(authorization|proxy-authorization|x-forwarded-authorization)(\s*:\s*)(bearer|basic|digest)(\s+)([^\s,;]+)`)
	headerLineSecretRe = regexp.MustCompile(`(?im)\b(cookie|set-cookie|set-cookie2|x-api-key|x-auth-token|x-auth-user|x-csrf-token|x-xsrf-token|x-session-token|x-amz-security-token|www-authenticate|sec-websocket-key)\b(\s*:\s*)([^\r\n]+)`)
	authOpaqueHeaderRe = regexp.MustCompile(`(?im)\b(authorization|proxy-authorization|x-forwarded-authorization)(\s*:\s*)([^\r\n]+)`)
	bearerBasicRe      = regexp.MustCompile(`(?i)\b(bearer|basic|digest)(\s+|(?:\+|%20))[A-Za-z0-9._~+/=-]{6,}`)
	urlUserinfoRe      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@"'<>:]+:[^\s/@"'<>]+@)`)
	urlAnyRe           = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
	escapedJSONKVRe    = regexp.MustCompile(`(?i)(\\"(?:password|passwd|pwd|passphrase|sslpassword|secret|client_secret|private_key|api_key|apikey|token|access_token|refresh_token|id_token|auth_token|oauth_token|session_id|sessionid|csrf_token|csrfToken|xsrf_token|xsrfToken|_csrf|authenticity_token|authorization|proxy-authorization|cookie|set-cookie|set-cookie2|x-api-key|x-csrf-token|x-xsrf-token)\\"\s*:\s*\\")(?:[^"\\]|\\[^"])*?(\\")`)
	kvSecretRe         = regexp.MustCompile(`(?i)\b(api_key|apikey|api-key|x-api-key|x_api_key|x-auth-token|x_auth_token|x-csrf-token|x_csrf_token|x-xsrf-token|x_xsrf_token|csrf_token|csrf-token|xsrf_token|xsrf-token|token|secret|password|passwd|pwd|passphrase|sslpassword|cookie|set-cookie|set-cookie2|private_key|private-key|client_secret|client-secret|access_token|access-token|refresh_token|refresh-token|id_token|id-token|session_id|session-id|sessionid|auth_token|auth-token|oauth_token|oauth-token|oauth_verifier|aws_secret_access_key|aws-secret-access-key|awsaccesskeyid|x_amz_security_token|x-amz-security-token|x_amz_signature|x-amz-signature|x_amz_credential|x-amz-credential|secret_key|access_key|authenticity_token|_csrf|__requestverificationtoken|signature|sig)\b(\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;'"&<>\r\n]+)`)
	knownSecretTokenRe = regexp.MustCompile(`\b(ghp_[A-Za-z0-9_]{10,}|gho_[A-Za-z0-9_]{10,}|ghu_[A-Za-z0-9_]{10,}|ghs_[A-Za-z0-9_]{10,}|ghr_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{10,}|glpat-[A-Za-z0-9_-]{10,}|xox[baprs]-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?)\b`)

	// DOM attribute redaction: quoted, single-quoted, or unquoted attributes; mixed-case safe.
	htmlInputTagRe            = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	htmlMetaTagRe             = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	htmlTextareaBlockRe       = regexp.MustCompile(`(?is)(<textarea\b[^>]*>)(.*?)(</textarea\s*>)`)
	htmlAttrTypeSensitiveRe   = regexp.MustCompile(`(?i)\btype\s*=\s*(?:"(?:password|hidden)"|'(?:password|hidden)'|(?:password|hidden)(?:\s|/?>|$))`)
	htmlAttrSensitiveNameRe   = regexp.MustCompile(`(?i)\b(?:name|id|http-equiv|property)\s*=\s*(?:"[^"]*(?:password|passwd|pwd|secret|token|api_key|apikey|api-key|auth|csrf|xsrf|nonce|session|cookie|verificationtoken)[^"]*"|'[^']*(?:password|passwd|pwd|secret|token|api_key|apikey|api-key|auth|csrf|xsrf|nonce|session|cookie|verificationtoken)[^']*'|[^\s"'/>]*(?:password|passwd|pwd|secret|token|api_key|apikey|api-key|auth|csrf|xsrf|nonce|session|cookie|verificationtoken)[^\s"'/>]*)`)
	htmlAttrValueRe           = regexp.MustCompile(`(?i)(\bvalue\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	htmlAttrContentRe         = regexp.MustCompile(`(?i)(\bcontent\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	htmlSensitiveDataAttrRe   = regexp.MustCompile(`(?i)(\bdata-(?:token|secret|password|passwd|auth|api-key|apikey|csrf|xsrf|session|nonce|cookie|jwt|key)[a-z0-9_-]*\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	htmlOpenTagPendingStartRe = regexp.MustCompile(`(?i)<(?:input|meta)\b`)
	htmlOpenTextareaStartRe   = regexp.MustCompile(`(?i)<textarea\b`)
	htmlCloseTextareaRe       = regexp.MustCompile(`(?i)</textarea\s*>`)
	htmlSniffRe               = regexp.MustCompile(`(?is)^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<form\b|<meta\b|<input\b|<textarea\b|<script\b|<\?xml\b|<svg\b)`)
	jsonPairFallbackRe        = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|passphrase|sslpassword|secret|client_secret|private_key|api_key|apikey|token|access_token|refresh_token|id_token|auth_token|oauth_token|session_id|sessionid|csrf_token|xsrf_token|_csrf|authenticity_token|authorization|proxy-authorization|cookie|set-cookie|set-cookie2|x-api-key|x-csrf-token|x-xsrf-token)"\s*:\s*)(?:"(?:\\.|[^"\\])*"|[^,}\]\r\n]+)`)
)

func normalizeKeyName(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, ".", "_")
	return norm
}

func isSensitiveKeyName(raw string) bool {
	_, ok := sensitiveKeyExactSet[normalizeKeyName(raw)]
	return ok
}

var sensitiveURLParamSet = map[string]struct{}{
	"code":                 {},
	"auth":                 {},
	"key":                  {},
	"secret_key":           {},
	"access_key":           {},
	"sig":                  {},
	"signature":            {},
	"oauth_token":          {},
	"oauth_verifier":       {},
	"x_amz_signature":      {},
	"x_amz_security_token": {},
	"x_amz_credential":     {},
	"awsaccesskeyid":       {},
	"sslpassword":          {},
}

func isSensitiveURLQueryParam(raw string) bool {
	norm := normalizeKeyName(raw)
	if _, ok := sensitiveKeyExactSet[norm]; ok {
		return true
	}
	_, ok := sensitiveURLParamSet[norm]
	return ok
}

// RedactText applies canonical deterministic secret/credential scrubbing to unstructured text strings
// without HTML-escaping or corrupting benign formatting/newlines. Shared across evidence scrubbing and
// execution live log/telemetry redaction (broker.go).
func RedactText(raw string) string {
	if raw == "" {
		return ""
	}
	out := raw
	if strings.Contains(out, "-----BEGIN ") {
		out = pemPrivateKeyBlockRe.ReplaceAllString(out, redactedPrivateKeyValue)
		if pemPrivateKeyStartRe.MatchString(out) {
			out = pemPrivateKeyStartRe.ReplaceAllString(out, redactedPrivateKeyValue)
		}
	}
	hasColon := strings.IndexByte(out, ':') >= 0
	if hasColon {
		out = authSchemeHeaderRe.ReplaceAllString(out, "${1}${2}${3}${4}"+redactedValue)
		out = headerLineSecretRe.ReplaceAllString(out, "${1}${2}"+redactedValue)
		// Redact opaque non-scheme Authorization headers to EOL (fail-closed) without swallowing benign log text after redacted Bearer/Basic/Digest tokens.
		out = authOpaqueHeaderRe.ReplaceAllStringFunc(out, func(match string) string {
			sub := authOpaqueHeaderRe.FindStringSubmatch(match)
			if len(sub) != 4 {
				return match
			}
			val := strings.TrimSpace(sub[3])
			lower := strings.ToLower(val)
			if strings.HasPrefix(lower, "bearer "+strings.ToLower(redactedValue)) ||
				strings.HasPrefix(lower, "basic "+strings.ToLower(redactedValue)) ||
				strings.HasPrefix(lower, "digest "+strings.ToLower(redactedValue)) {
				return match
			}
			return sub[1] + sub[2] + redactedValue
		})
	}
	if strings.ContainsAny(out, "bBdD") {
		out = bearerBasicRe.ReplaceAllString(out, "${1}${2}"+redactedValue)
	}
	if hasColon && strings.Contains(out, "://") {
		out = urlUserinfoRe.ReplaceAllString(out, "${1}"+redactedValue+"@")
		out = urlAnyRe.ReplaceAllStringFunc(out, redactURLString)
	}
	if hasColon && strings.IndexByte(out, '"') >= 0 {
		if strings.Contains(out, `\"`) {
			out = escapedJSONKVRe.ReplaceAllString(out, "${1}"+redactedValue+"${2}")
		}
		out = jsonPairFallbackRe.ReplaceAllStringFunc(out, func(match string) string {
			colon := strings.IndexByte(match, ':')
			if colon < 0 {
				return match
			}
			prefix := match[:colon+1]
			val := strings.TrimSpace(match[colon+1:])
			if val == "null" {
				return match
			}
			return prefix + `"` + redactedValue + `"`
		})
	}
	if hasColon || strings.IndexByte(out, '=') >= 0 {
		out = kvSecretRe.ReplaceAllString(out, "${1}${2}"+redactedValue)
	}
	if strings.ContainsAny(out, "_-") ||
		strings.Contains(out, "AIza") ||
		strings.Contains(out, "AKIA") ||
		strings.Contains(out, "ASIA") ||
		strings.Contains(out, "eyJ") {
		out = knownSecretTokenRe.ReplaceAllString(out, redactedValue)
	}
	return out
}

func redactURLString(rawURL string) string {
	suffix := ""
	cleaned := rawURL
	for len(cleaned) > 0 {
		last := cleaned[len(cleaned)-1]
		if last == ')' || last == ']' || last == ',' || last == ';' || last == '.' {
			suffix = string(last) + suffix
			cleaned = cleaned[:len(cleaned)-1]
		} else {
			break
		}
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return urlUserinfoRe.ReplaceAllString(rawURL, "${1}"+redactedValue+"@")
	}
	changed := false
	if u.User != nil {
		u.User = url.User(redactedValue)
		changed = true
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k, vals := range q {
			if isSensitiveURLQueryParam(k) && len(vals) > 0 {
				for i := range vals {
					vals[i] = redactedValue
				}
				q[k] = vals
				changed = true
			} else {
				for i, v := range vals {
					rv := RedactText(v)
					if rv != v {
						vals[i] = rv
						changed = true
					}
				}
				q[k] = vals
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	if !changed {
		return rawURL
	}
	return u.String() + suffix
}

func redactDOMSnapshot(raw string) string {
	if raw == "" {
		return ""
	}
	out := RedactText(raw)
	out = htmlInputTagRe.ReplaceAllStringFunc(out, func(tag string) string {
		if htmlAttrTypeSensitiveRe.MatchString(tag) || htmlAttrSensitiveNameRe.MatchString(tag) {
			return htmlAttrValueRe.ReplaceAllString(tag, `${1}"`+redactedValue+`"`)
		}
		return tag
	})
	out = htmlMetaTagRe.ReplaceAllStringFunc(out, func(tag string) string {
		if htmlAttrSensitiveNameRe.MatchString(tag) {
			return htmlAttrContentRe.ReplaceAllString(tag, `${1}"`+redactedValue+`"`)
		}
		return tag
	})
	out = htmlTextareaBlockRe.ReplaceAllStringFunc(out, func(block string) string {
		subs := htmlTextareaBlockRe.FindStringSubmatch(block)
		if len(subs) != 4 {
			return block
		}
		if htmlAttrSensitiveNameRe.MatchString(subs[1]) {
			return subs[1] + redactedValue + subs[3]
		}
		return subs[1] + RedactText(subs[2]) + subs[3]
	})
	out = htmlSensitiveDataAttrRe.ReplaceAllString(out, `${1}"`+redactedValue+`"`)
	return out
}

func hasSafeBinaryMagic(head []byte) bool {
	if len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return true // PNG
	}
	if len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff {
		return true // JPEG
	}
	if len(head) >= 6 && (bytes.Equal(head[:6], []byte("GIF87a")) || bytes.Equal(head[:6], []byte("GIF89a"))) {
		return true // GIF
	}
	if len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && (bytes.Equal(head[8:12], []byte("WEBP")) || bytes.Equal(head[8:12], []byte("WAVE"))) {
		return true // WebP / WAV
	}
	if len(head) >= 2 && head[0] == 'B' && head[1] == 'M' {
		return true // BMP
	}
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{0x00, 0x00, 0x01, 0x00}) {
		return true // ICO
	}
	if len(head) >= 5 && bytes.Equal(head[:5], []byte("%PDF-")) {
		return true // PDF
	}
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{0x1a, 0x45, 0xdf, 0xa3}) {
		return true // WebM / EBML
	}
	if len(head) >= 8 && bytes.Equal(head[4:8], []byte("ftyp")) {
		return true // MP4 / AVIF / HEIF
	}
	if len(head) >= 4 && (bytes.Equal(head[:4], []byte("wOFF")) || bytes.Equal(head[:4], []byte("wOF2"))) {
		return true // WOFF / WOFF2
	}
	if len(head) >= 4 && (bytes.Equal(head[:4], []byte{0x00, 0x01, 0x00, 0x00}) || bytes.Equal(head[:4], []byte("OTTO"))) {
		return true // TTF / OTF
	}
	if len(head) >= 16 && bytes.Equal(head[:16], []byte("SQLite format 3\x00")) {
		return true // SQLite
	}
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{0x00, 'a', 's', 'm'}) {
		return true // WASM
	}
	if len(head) >= 4 && (bytes.Equal(head[:4], []byte{'I', 'I', '*', 0x00}) || bytes.Equal(head[:4], []byte{'M', 'M', 0x00, '*'})) {
		return true // TIFF
	}
	if len(head) >= 4 && (bytes.Equal(head[:4], []byte("OggS")) || bytes.Equal(head[:4], []byte("fLaC")) || bytes.Equal(head[:3], []byte("ID3"))) {
		return true // Audio
	}
	return false
}

func isPrintableUTF8Sample(sample []byte) bool {
	if len(sample) == 0 {
		return true
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	// Trim possible incomplete UTF-8 rune at peek boundary.
	trimmed := sample
	for i := 0; i < utf8.UTFMax && len(trimmed) > 0; i++ {
		if utf8.Valid(trimmed) {
			break
		}
		trimmed = trimmed[:len(trimmed)-1]
	}
	if !utf8.Valid(trimmed) || len(trimmed) == 0 {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(trimmed) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			printable++
		}
	}
	return total > 0 && printable*100/total >= 85
}

func scrubJSONValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		if rawName, hasName := val["name"].(string); hasName {
			if isSensitiveKeyName(rawName) || isSensitiveURLQueryParam(rawName) {
				hasVal := false
				for k := range val {
					if strings.EqualFold(k, "value") {
						hasVal = true
						break
					}
				}
				if hasVal {
					for k, child := range val {
						if strings.EqualFold(k, "value") && child != nil {
							out[k] = redactedValue
						} else {
							out[k] = scrubJSONValue(child)
						}
					}
					return out
				}
			}
		}
		encStr, _ := val["encoding"].(string)
		mimeStr, _ := val["mimeType"].(string)
		for k, child := range val {
			if isSensitiveKeyName(k) {
				if child == nil {
					out[k] = nil
				} else {
					out[k] = redactedValue
				}
				continue
			}
			if strings.EqualFold(k, "cookies") {
				if arr, isArr := child.([]any); isArr {
					out[k] = scrubNameValueArray(arr, nil)
					continue
				}
			}
			if strings.EqualFold(k, "queryString") || strings.EqualFold(k, "params") {
				if arr, isArr := child.([]any); isArr {
					out[k] = scrubNameValueArray(arr, isSensitiveURLQueryParam)
					continue
				}
			}
			if k == "text" || k == "body" {
				if s, isStr := child.(string); isStr {
					if strings.EqualFold(strings.TrimSpace(encStr), "base64") {
						scrubbed, sErr := scrubHARBase64Body(s, mimeStr)
						if sErr == nil {
							out[k] = scrubbed
							continue
						}
						out[k] = redactedValue
						continue
					}
					out[k] = scrubStructuredPayloadString(s)
					continue
				}
			}
			out[k] = scrubJSONValue(child)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = scrubJSONValue(elem)
		}
		return out
	case string:
		return RedactText(val)
	default:
		return val
	}
}

func scrubNameValueArray(arr []any, matchName func(string) bool) []any {
	out := make([]any, len(arr))
	for i, elem := range arr {
		out[i] = scrubNameValueElement(elem, matchName)
	}
	return out
}

func scrubNameValueElement(elem any, matchName func(string) bool) any {
	obj, ok := elem.(map[string]any)
	if !ok {
		return scrubJSONValue(elem)
	}
	if matchName != nil {
		name, _ := obj["name"].(string)
		if !matchName(name) {
			return scrubJSONValue(elem)
		}
	}
	scrubbedObj := make(map[string]any, len(obj))
	for k, v := range obj {
		if strings.EqualFold(k, "value") && v != nil {
			scrubbedObj[k] = redactedValue
		} else {
			scrubbedObj[k] = scrubJSONValue(v)
		}
	}
	return scrubbedObj
}

func scrubFormURLEncoded(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.Contains(trimmed, "=") || strings.ContainsAny(trimmed, "\n\r") {
		return "", false
	}
	// Reject obvious prose/headers that happen to contain '=' unless they parse cleanly as query pairs.
	if strings.Contains(trimmed, " ") && !strings.Contains(trimmed, "&") {
		return "", false
	}
	vals, err := url.ParseQuery(trimmed)
	if err != nil || len(vals) == 0 {
		return "", false
	}
	changed := false
	for k, list := range vals {
		if isSensitiveKeyName(k) || isSensitiveURLQueryParam(k) {
			for i := range list {
				list[i] = redactedValue
			}
			vals[k] = list
			changed = true
			continue
		}
		for i, v := range list {
			rv := RedactText(v)
			if rv != v {
				list[i] = rv
				changed = true
			}
		}
		vals[k] = list
	}
	if !changed {
		return raw, true
	}
	return vals.Encode(), true
}

func scrubStructuredPayloadString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if scrubbed, ok := tryScrubJSONBytes([]byte(trimmed)); ok {
			return string(scrubbed)
		}
	}
	if htmlSniffRe.MatchString(trimmed) {
		return redactDOMSnapshot(raw)
	}
	if scrubbed, ok := scrubFormURLEncoded(trimmed); ok {
		return scrubbed
	}
	return RedactText(raw)
}

func isTextualMIMEType(mimeType string) bool {
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	if idx := strings.IndexByte(mt, ';'); idx >= 0 {
		mt = strings.TrimSpace(mt[:idx])
	}
	if mt == "" {
		return false
	}
	if strings.HasPrefix(mt, "text/") ||
		strings.Contains(mt, "json") ||
		strings.Contains(mt, "xml") ||
		strings.Contains(mt, "html") ||
		strings.Contains(mt, "javascript") ||
		strings.Contains(mt, "ecmascript") ||
		strings.Contains(mt, "x-www-form-urlencoded") ||
		strings.Contains(mt, "multipart/form-data") ||
		strings.Contains(mt, "yaml") ||
		strings.Contains(mt, "svg") {
		return true
	}
	return false
}

func decodeBase64Strict(encoded string) ([]byte, error) {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, encoded)
	if compact == "" {
		return nil, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(compact); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(compact); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.URLEncoding.DecodeString(compact); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(compact); err == nil {
		return decoded, nil
	}
	return nil, fmt.Errorf("%w: invalid base64 HAR body", ErrScrubFailed)
}

// scrubHARBase64Body safely decodes HAR encoding="base64" bodies within bounded size,
// preserves genuine binary media/font payloads, scrubs recognized structured/text formats,
// re-encodes with standard base64, and fails closed on corrupt/oversized/unidentifiable bodies.
func scrubHARBase64Body(encoded, mimeType string) (string, error) {
	return scrubHARBase64BodyWithBudget(encoded, mimeType, nil)
}

func scrubHARBase64BodyWithBudget(encoded, mimeType string, budget *harBase64Budget) (string, error) {
	if len(encoded) > maxHARBase64EncodedBytes {
		return "", fmt.Errorf("%w: HAR base64 body exceeds %d byte bound", ErrScrubFailed, maxHARBase64EncodedBytes)
	}
	if err := budget.charge(int64(len(encoded))); err != nil {
		return "", err
	}
	decoded, err := decodeBase64Strict(encoded)
	if err != nil {
		return "", err
	}
	if len(decoded) == 0 {
		return "", nil
	}

	mt := strings.ToLower(strings.TrimSpace(mimeType))
	textualMIME := isTextualMIMEType(mt)

	// Preserve genuine binary payloads (PNG, JPEG, GIF, WebP, fonts, media, PDF, WASM) when MIME is not textual.
	if !textualMIME && hasSafeBinaryMagic(decoded) {
		return encoded, nil
	}

	if !utf8.Valid(decoded) || bytes.IndexByte(decoded, 0) >= 0 {
		// Unidentifiable non-UTF-8 / NUL payload without recognized binary magic: fail closed.
		return "", fmt.Errorf("%w: unidentifiable binary HAR base64 body rejected (fail-closed)", ErrScrubFailed)
	}

	text := string(decoded)
	trimmed := strings.TrimSpace(text)
	var sanitized string

	switch {
	case strings.Contains(mt, "json"):
		out, ok := tryScrubJSONBytes([]byte(trimmed))
		if !ok {
			return "", fmt.Errorf("%w: invalid JSON inside HAR base64 body", ErrScrubFailed)
		}
		sanitized = string(out)
	case strings.Contains(mt, "x-www-form-urlencoded"):
		out, ok := scrubFormURLEncoded(trimmed)
		if !ok {
			sanitized = RedactText(text)
		} else {
			sanitized = out
		}
	case strings.Contains(mt, "html") || strings.Contains(mt, "xml") || strings.Contains(mt, "svg") || htmlSniffRe.MatchString(trimmed):
		sanitized = redactDOMSnapshot(text)
	default:
		sanitized = scrubStructuredPayloadString(text)
	}

	return base64.StdEncoding.EncodeToString([]byte(sanitized)), nil
}

func tryScrubJSONBytes(raw []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, false
	}
	scrubbed := scrubJSONValue(parsed)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(scrubbed); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true
}

func scrubJSONBytesStrict(raw []byte) ([]byte, error) {
	out, ok := tryScrubJSONBytes(raw)
	if !ok {
		return nil, fmt.Errorf("%w: invalid JSON document", ErrScrubFailed)
	}
	return out, nil
}

// writeJSONString writes a JSON-encoded string without HTML escaping directly to w.
func writeJSONString(w io.Writer, s string) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	_, err := w.Write(out)
	return err
}

func writeJSONScalar(w io.Writer, tok json.Token) error {
	switch v := tok.(type) {
	case nil:
		_, err := w.Write([]byte("null"))
		return err
	case bool:
		if v {
			_, err := w.Write([]byte("true"))
			return err
		}
		_, err := w.Write([]byte("false"))
		return err
	case json.Number:
		_, err := w.Write([]byte(v.String()))
		return err
	case float64:
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	case string:
		return writeJSONString(w, RedactText(v))
	default:
		return fmt.Errorf("%w: unexpected JSON token type %T", ErrScrubFailed, tok)
	}
}

func skipJSONValue(ctx context.Context, dec *json.Decoder, depth int) (isNull bool, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	if depth > DefaultMaxJSONDepth {
		return false, fmt.Errorf("%w: JSON nesting depth exceeds %d", ErrScrubFailed, DefaultMaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if tok == nil {
		return true, nil
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false, nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return false, err
			}
			if _, err := skipJSONValue(ctx, dec, depth+1); err != nil {
				return false, err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return false, fmt.Errorf("%w: unclosed JSON object", ErrScrubFailed)
		}
		return false, nil
	case '[':
		for dec.More() {
			if _, err := skipJSONValue(ctx, dec, depth+1); err != nil {
				return false, err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return false, fmt.Errorf("%w: unclosed JSON array", ErrScrubFailed)
		}
		return false, nil
	default:
		return false, fmt.Errorf("%w: unexpected JSON delimiter %q", ErrScrubFailed, delim)
	}
}

// scrubJSONStreamCtx streams a single JSON document from r directly into w with bounded memory
// (never building a full-document AST) while preserving HAR/trace header/cookie/query/body/base64 scrubbing.
func scrubJSONStreamCtx(ctx context.Context, r io.Reader, w io.Writer, maxInBytes, maxOutBytes int64) error {
	utf8R := newUTF8CheckReader(ctx, r, maxInBytes, true)
	dec := json.NewDecoder(bufio.NewReaderSize(utf8R, streamChunkSize))
	dec.UseNumber()
	bw := &boundedWriter{w: w, max: maxOutBytes}
	budget := newHARBase64Budget()

	if err := scrubJSONStreamValue(ctx, dec, bw, 0, nil, budget); err != nil {
		if utf8R.stickyErr != nil {
			return utf8R.stickyErr
		}
		return wrapScrubPassThrough(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if utf8R.stickyErr != nil {
			return utf8R.stickyErr
		}
		if err == nil {
			return fmt.Errorf("%w: trailing content after JSON document", ErrScrubFailed)
		}
		return wrapScrubPassThrough(err)
	}
	if utf8R.stickyErr != nil {
		return utf8R.stickyErr
	}
	return nil
}

func wrapScrubPassThrough(err error) error {
	if errors.Is(err, ErrFileTooLarge) ||
		errors.Is(err, ErrExecutionQuotaExceeded) ||
		errors.Is(err, ErrUnsafePath) ||
		errors.Is(err, ErrUnsupportedMediaType) ||
		errors.Is(err, ErrScrubFailed) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: invalid JSON document: %v", ErrScrubFailed, err)
}

func scrubJSONStreamValue(ctx context.Context, dec *json.Decoder, w io.Writer, depth int, nvMatch func(string) bool, budget *harBase64Budget) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if depth > DefaultMaxJSONDepth {
		return fmt.Errorf("%w: JSON nesting depth exceeds %d", ErrScrubFailed, DefaultMaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return writeJSONScalar(w, tok)
	}
	switch delim {
	case '{':
		if nvMatch != nil {
			return scrubNameValueStreamObject(ctx, dec, w, depth+1, nvMatch)
		}
		return scrubGenericStreamObject(ctx, dec, w, depth+1, budget)
	case '[':
		if _, err := w.Write([]byte("[")); err != nil {
			return err
		}
		first := true
		for dec.More() {
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			first = false
			if err := scrubJSONStreamValue(ctx, dec, w, depth+1, nvMatch, budget); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("%w: unclosed JSON array", ErrScrubFailed)
		}
		_, err = w.Write([]byte("]"))
		return err
	default:
		return fmt.Errorf("%w: unexpected JSON delimiter %q", ErrScrubFailed, delim)
	}
}

func scrubNameValueStreamObject(ctx context.Context, dec *json.Decoder, w io.Writer, depth int, matchName func(string) bool) error {
	obj, ok, err := readBoundedJSONObject(ctx, dec, depth, maxNameValueElemBytes)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: name/value entry exceeds %d byte bound", ErrScrubFailed, maxNameValueElemBytes)
	}
	scrubbed := scrubNameValueElement(obj, matchName)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(scrubbed); err != nil {
		return err
	}
	_, err = w.Write(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return err
}

func matchAllCookies(_ string) bool { return true }

type deferredBodyEntry struct {
	key string
	val string
}

func scrubGenericStreamObject(ctx context.Context, dec *json.Decoder, w io.Writer, depth int, budget *harBase64Budget) error {
	if _, err := w.Write([]byte("{")); err != nil {
		return err
	}
	first := true
	hasDeferredValue := false
	var deferredVal any
	seenName := ""
	hasName := false

	// Order-independent tracking for HAR content/postData base64 bodies.
	var objEncoding string
	var objMimeType string
	var deferredBodies []deferredBodyEntry
	var deferredBytes int64
	sawOversizedBody := false

	flushDeferred := func(forceRedact bool) error {
		if !hasDeferredValue {
			return nil
		}
		hasDeferredValue = false
		if !first {
			if _, err := w.Write([]byte(",")); err != nil {
				return err
			}
		}
		first = false
		if err := writeJSONString(w, "value"); err != nil {
			return err
		}
		if _, err := w.Write([]byte(":")); err != nil {
			return err
		}
		if forceRedact && deferredVal != nil {
			return writeJSONString(w, redactedValue)
		}
		return writeJSONScalar(w, deferredVal)
	}

	flushDeferredBodies := func() error {
		for _, entry := range deferredBodies {
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			first = false
			if err := writeJSONString(w, entry.key); err != nil {
				return err
			}
			if _, err := w.Write([]byte(":")); err != nil {
				return err
			}
			if strings.EqualFold(strings.TrimSpace(objEncoding), "base64") {
				sanitized, err := scrubHARBase64BodyWithBudget(entry.val, objMimeType, budget)
				if err != nil {
					return err
				}
				if err := writeJSONString(w, sanitized); err != nil {
					return err
				}
			} else {
				if err := writeJSONString(w, scrubStructuredPayloadString(entry.val)); err != nil {
					return err
				}
			}
		}
		deferredBodies = nil
		return nil
	}

	for dec.More() {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("%w: non-string JSON object key", ErrScrubFailed)
		}

		// Track HAR encoding & mimeType metadata for order-independent base64 body scrubbing.
		if k == "encoding" || k == "mimeType" {
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if s, isStr := valTok.(string); isStr {
				if k == "encoding" {
					objEncoding = s
					if sawOversizedBody && strings.EqualFold(strings.TrimSpace(objEncoding), "base64") {
						return fmt.Errorf("%w: HAR base64 body exceeds %d byte bound (encoding after body)", ErrScrubFailed, maxHARBase64EncodedBytes)
					}
				} else {
					objMimeType = s
				}
			}
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			first = false
			if err := writeJSONString(w, k); err != nil {
				return err
			}
			if _, err := w.Write([]byte(":")); err != nil {
				return err
			}
			if delim, isDelim := valTok.(json.Delim); isDelim {
				if err := streamFromOpeningDelim(ctx, dec, w, delim, depth+1, nil, budget); err != nil {
					return err
				}
			} else if err := writeJSONScalar(w, valTok); err != nil {
				return err
			}
			continue
		}

		// Handle "name"+"value" pair in any key order when value is a bounded scalar.
		if k == "name" {
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if s, isStr := valTok.(string); isStr {
				seenName = s
				hasName = true
				if hasDeferredValue {
					if err := flushDeferred(isSensitiveKeyName(seenName) || isSensitiveURLQueryParam(seenName)); err != nil {
						return err
					}
				}
			} else if delim, isDelim := valTok.(json.Delim); isDelim {
				if err := flushDeferred(false); err != nil {
					return err
				}
				if !first {
					if _, err := w.Write([]byte(",")); err != nil {
						return err
					}
				}
				first = false
				if err := writeJSONString(w, k); err != nil {
					return err
				}
				if _, err := w.Write([]byte(":")); err != nil {
					return err
				}
				if err := streamFromOpeningDelim(ctx, dec, w, delim, depth+1, nil, budget); err != nil {
					return err
				}
				continue
			}
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			first = false
			if err := writeJSONString(w, k); err != nil {
				return err
			}
			if _, err := w.Write([]byte(":")); err != nil {
				return err
			}
			if err := writeJSONScalar(w, valTok); err != nil {
				return err
			}
			continue
		}

		if strings.EqualFold(k, "value") {
			if hasName && (isSensitiveKeyName(seenName) || isSensitiveURLQueryParam(seenName)) {
				isNull, err := skipJSONValue(ctx, dec, depth+1)
				if err != nil {
					return err
				}
				if !first {
					if _, err := w.Write([]byte(",")); err != nil {
						return err
					}
				}
				first = false
				if err := writeJSONString(w, k); err != nil {
					return err
				}
				if isNull {
					_, err = w.Write([]byte(":null"))
				} else {
					_, err = w.Write([]byte(`:"` + redactedValue + `"`))
				}
				if err != nil {
					return err
				}
				continue
			}
			if !hasName && k == "value" {
				valTok, err := dec.Token()
				if err != nil {
					return err
				}
				delim, isDelim := valTok.(json.Delim)
				if !isDelim {
					if s, isStr := valTok.(string); !isStr || len(s) <= maxDeferredScalarBytes {
						deferredVal = valTok
						hasDeferredValue = true
						continue
					}
					if !first {
						if _, err := w.Write([]byte(",")); err != nil {
							return err
						}
					}
					first = false
					if err := writeJSONString(w, k); err != nil {
						return err
					}
					if _, err := w.Write([]byte(":")); err != nil {
						return err
					}
					if err := writeJSONScalar(w, valTok); err != nil {
						return err
					}
					continue
				}
				if !first {
					if _, err := w.Write([]byte(",")); err != nil {
						return err
					}
				}
				first = false
				if err := writeJSONString(w, k); err != nil {
					return err
				}
				if _, err := w.Write([]byte(":")); err != nil {
					return err
				}
				if err := streamFromOpeningDelim(ctx, dec, w, delim, depth+1, nil, budget); err != nil {
					return err
				}
				continue
			}
		}

		if k == "text" || k == "body" {
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if s, isStr := valTok.(string); isStr {
				if len(s) > maxHARBase64EncodedBytes && strings.EqualFold(strings.TrimSpace(objEncoding), "base64") {
					return fmt.Errorf("%w: HAR base64 body exceeds %d byte bound", ErrScrubFailed, maxHARBase64EncodedBytes)
				}
				// Defer until object closes so encoding="base64" and mimeType arriving after text/body are honored,
				// bounded per object so duplicate keys or text+body cannot bypass memory limits.
				if len(s) <= maxHARBase64EncodedBytes {
					if deferredBytes+int64(len(s)) > maxHARObjectDeferredBytes {
						return fmt.Errorf("%w: aggregate deferred HAR body bytes in object exceed %d byte bound", ErrScrubFailed, maxHARObjectDeferredBytes)
					}
					deferredBytes += int64(len(s))
					deferredBodies = append(deferredBodies, deferredBodyEntry{key: k, val: s})
					continue
				}
				sawOversizedBody = true
				if !first {
					if _, err := w.Write([]byte(",")); err != nil {
						return err
					}
				}
				first = false
				if err := writeJSONString(w, k); err != nil {
					return err
				}
				if _, err := w.Write([]byte(":")); err != nil {
					return err
				}
				if err := writeJSONString(w, scrubStructuredPayloadString(s)); err != nil {
					return err
				}
				continue
			}
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			first = false
			if err := writeJSONString(w, k); err != nil {
				return err
			}
			if _, err := w.Write([]byte(":")); err != nil {
				return err
			}
			if delim, isDelim := valTok.(json.Delim); isDelim {
				if err := streamFromOpeningDelim(ctx, dec, w, delim, depth+1, nil, budget); err != nil {
					return err
				}
				continue
			}
			if err := writeJSONScalar(w, valTok); err != nil {
				return err
			}
			continue
		}

		if !first {
			if _, err := w.Write([]byte(",")); err != nil {
				return err
			}
		}
		first = false
		if err := writeJSONString(w, k); err != nil {
			return err
		}
		if _, err := w.Write([]byte(":")); err != nil {
			return err
		}

		if isSensitiveKeyName(k) {
			isNull, err := skipJSONValue(ctx, dec, depth+1)
			if err != nil {
				return err
			}
			if isNull {
				if _, err := w.Write([]byte("null")); err != nil {
					return err
				}
			} else {
				if _, err := w.Write([]byte(`"` + redactedValue + `"`)); err != nil {
					return err
				}
			}
			continue
		}

		if strings.EqualFold(k, "cookies") {
			if err := scrubJSONStreamValue(ctx, dec, w, depth+1, matchAllCookies, budget); err != nil {
				return err
			}
			continue
		}
		if strings.EqualFold(k, "queryString") || strings.EqualFold(k, "params") {
			if err := scrubJSONStreamValue(ctx, dec, w, depth+1, isSensitiveURLQueryParam, budget); err != nil {
				return err
			}
			continue
		}
		if strings.EqualFold(k, "headers") {
			if err := scrubJSONStreamValue(ctx, dec, w, depth+1, isSensitiveKeyName, budget); err != nil {
				return err
			}
			continue
		}

		if err := scrubJSONStreamValue(ctx, dec, w, depth+1, nil, budget); err != nil {
			return err
		}
	}

	if hasDeferredValue {
		if err := flushDeferred(hasName && (isSensitiveKeyName(seenName) || isSensitiveURLQueryParam(seenName))); err != nil {
			return err
		}
	}
	if err := flushDeferredBodies(); err != nil {
		return err
	}

	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return fmt.Errorf("%w: unclosed JSON object", ErrScrubFailed)
	}
	_, err = w.Write([]byte("}"))
	return err
}

func streamFromOpeningDelim(ctx context.Context, dec *json.Decoder, w io.Writer, delim json.Delim, depth int, nvMatch func(string) bool, budget *harBase64Budget) error {
	switch delim {
	case '{':
		if nvMatch != nil {
			return scrubNameValueStreamObject(ctx, dec, w, depth, nvMatch)
		}
		return scrubGenericStreamObject(ctx, dec, w, depth, budget)
	case '[':
		if _, err := w.Write([]byte("[")); err != nil {
			return err
		}
		first := true
		for dec.More() {
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return err
				}
			}
			first = false
			if err := scrubJSONStreamValue(ctx, dec, w, depth, nvMatch, budget); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("%w: unclosed JSON array", ErrScrubFailed)
		}
		_, err = w.Write([]byte("]"))
		return err
	default:
		return fmt.Errorf("%w: unexpected JSON delimiter %q", ErrScrubFailed, delim)
	}
}

func readBoundedJSONObject(ctx context.Context, dec *json.Decoder, depth int, maxBytes int64) (map[string]any, bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
	}
	if depth > DefaultMaxJSONDepth {
		return nil, false, fmt.Errorf("%w: JSON nesting depth exceeds %d", ErrScrubFailed, DefaultMaxJSONDepth)
	}
	out := make(map[string]any)
	var seenBytes int64
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		k, ok := keyTok.(string)
		if !ok {
			return nil, false, fmt.Errorf("%w: non-string JSON object key", ErrScrubFailed)
		}
		seenBytes += int64(len(k)) + 4
		val, okSize, err := readBoundedJSONValue(ctx, dec, depth+1, maxBytes-seenBytes)
		if err != nil {
			return nil, false, err
		}
		if !okSize {
			return nil, false, nil
		}
		out[k] = val
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false, fmt.Errorf("%w: unclosed JSON object", ErrScrubFailed)
	}
	return out, true, nil
}

func readBoundedJSONValue(ctx context.Context, dec *json.Decoder, depth int, budget int64) (any, bool, error) {
	if budget <= 0 {
		return nil, false, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
	}
	if depth > DefaultMaxJSONDepth {
		return nil, false, fmt.Errorf("%w: JSON nesting depth exceeds %d", ErrScrubFailed, DefaultMaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return readBoundedJSONObject(ctx, dec, depth, budget)
		case '[':
			arr := make([]any, 0)
			rem := budget
			for dec.More() {
				elem, ok, err := readBoundedJSONValue(ctx, dec, depth+1, rem)
				if err != nil || !ok {
					return nil, ok, err
				}
				arr = append(arr, elem)
				rem -= 16
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, false, fmt.Errorf("%w: unclosed JSON array", ErrScrubFailed)
			}
			return arr, true, nil
		default:
			return nil, false, fmt.Errorf("%w: unexpected JSON delimiter %q", ErrScrubFailed, v)
		}
	case string:
		if int64(len(v)) > budget {
			return nil, false, nil
		}
		return v, true, nil
	default:
		return v, true, nil
	}
}

// scrubJSONLStream streams JSONL line-by-line from r directly into w with bounded token size.
func scrubJSONLStream(ctx context.Context, r io.Reader, w io.Writer, maxInBytes, maxOutBytes int64) error {
	br := bufio.NewReaderSize(newUTF8CheckReader(ctx, r, maxInBytes, true), streamChunkSize)
	bw := &boundedWriter{w: w, max: maxOutBytes}
	maxLine := DefaultMaxJSONLTokenBytes
	if maxInBytes > 0 && maxInBytes < int64(maxLine) {
		maxLine = int(maxInBytes) + 1024
	}
	for {
		line, err := readBoundedLine(br, maxLine)
		if err != nil && !errors.Is(err, io.EOF) {
			return wrapScrubPassThrough(err)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			scrubbed, sErr := scrubJSONBytesStrict(trimmed)
			if sErr != nil {
				return fmt.Errorf("%w: invalid JSONL entry: %v", ErrScrubFailed, sErr)
			}
			if _, wErr := bw.Write(scrubbed); wErr != nil {
				return wErr
			}
			if _, wErr := bw.Write([]byte("\n")); wErr != nil {
				return wErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

// scrubTextLineWithPEMState redacts one line while maintaining stateful multi-line PEM block tracking
// across line and streaming chunk boundaries.
func scrubTextLineWithPEMState(line string, inPEM *bool, domMode bool) string {
	if *inPEM {
		if endIdx := pemPrivateKeyEndRe.FindStringIndex(line); endIdx != nil {
			*inPEM = false
			rest := line[endIdx[1]:]
			if domMode {
				return redactedPrivateKeyValue + redactDOMSnapshot(rest)
			}
			return redactedPrivateKeyValue + RedactText(rest)
		}
		if strings.HasSuffix(line, "\n") {
			return redactedPrivateKeyValue + "\n"
		}
		return redactedPrivateKeyValue
	}

	if startIdx := pemPrivateKeyStartRe.FindStringIndex(line); startIdx != nil {
		if !pemPrivateKeyEndRe.MatchString(line[startIdx[1]:]) {
			*inPEM = true
			prefix := line[:startIdx[0]]
			if domMode {
				prefix = redactDOMSnapshot(prefix)
			} else {
				prefix = RedactText(prefix)
			}
			if strings.HasSuffix(line, "\n") {
				return prefix + redactedPrivateKeyValue + "\n"
			}
			return prefix + redactedPrivateKeyValue
		}
	}
	if domMode {
		return redactDOMSnapshot(line)
	}
	return RedactText(line)
}

// scrubTextStreamCtx streams plain-text logs line-by-line with bounded segment memory and
// stateful multi-line PEM block tracking. Fails closed if a single line exceeds maxLogLineSegmentBytes
// without a newline, preventing secrets (continuous tokens, Authorization/Cookie headers) from being
// split across segment boundaries and leaked in truncated form.
func scrubTextStreamCtx(ctx context.Context, r io.Reader, w io.Writer, maxInBytes, maxOutBytes int64) error {
	br := bufio.NewReaderSize(newUTF8CheckReader(ctx, r, maxInBytes, true), streamChunkSize)
	bw := &boundedWriter{w: w, max: maxOutBytes}
	inPEM := false

	for {
		seg, err := readBoundedLineSegment(br, maxLogLineSegmentBytes)
		if len(seg) > 0 {
			if !bytes.HasSuffix(seg, []byte("\n")) && !errors.Is(err, io.EOF) {
				return fmt.Errorf("%w: single text line exceeds %d-byte segment limit without newline (fail-closed)", ErrScrubFailed, maxLogLineSegmentBytes)
			}
			redacted := scrubTextLineWithPEMState(string(seg), &inPEM, false)
			if _, wErr := bw.Write([]byte(redacted)); wErr != nil {
				return wErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// scrubDOMStreamCtx streams HTML/DOM snapshots with a bounded accumulator for multi-line
// <input>, <meta>, <textarea>...</textarea> tags and multi-line PEM blocks. Fails closed if
// a single line exceeds maxLogLineSegmentBytes without newline or an unclosed sensitive tag
// construct exceeds maxDOMPendingTagBytes.
func scrubDOMStreamCtx(ctx context.Context, r io.Reader, w io.Writer, maxInBytes, maxOutBytes int64) error {
	br := bufio.NewReaderSize(newUTF8CheckReader(ctx, r, maxInBytes, true), streamChunkSize)
	bw := &boundedWriter{w: w, max: maxOutBytes}
	var pending string
	inPEM := false

	flushAll := func(s string) error {
		if s == "" {
			return nil
		}
		_, err := bw.Write([]byte(scrubTextLineWithPEMState(s, &inPEM, true)))
		return err
	}

	for {
		seg, err := readBoundedLineSegment(br, maxLogLineSegmentBytes)
		if len(seg) > 0 {
			if !bytes.HasSuffix(seg, []byte("\n")) && !errors.Is(err, io.EOF) {
				return fmt.Errorf("%w: single DOM line exceeds %d-byte segment limit without newline (fail-closed)", ErrScrubFailed, maxLogLineSegmentBytes)
			}
			combined := pending + string(seg)
			pending = ""

			if idx := lastUnclosedDOMConstruct(combined); idx >= 0 {
				if len(combined)-idx <= maxDOMPendingTagBytes {
					if wErr := flushAll(combined[:idx]); wErr != nil {
						return wErr
					}
					pending = combined[idx:]
				} else {
					return fmt.Errorf("%w: unclosed DOM tag construct exceeds %d-byte bound (fail-closed)", ErrScrubFailed, maxDOMPendingTagBytes)
				}
			} else {
				if wErr := flushAll(combined); wErr != nil {
					return wErr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return flushAll(pending)
			}
			return err
		}
	}
}

func lastUnclosedDOMConstruct(s string) int {
	earliest := -1
	// Unclosed <textarea ...> without matching </textarea>
	if locs := htmlOpenTextareaStartRe.FindAllStringIndex(s, -1); len(locs) > 0 {
		lastOpen := locs[len(locs)-1][0]
		if !htmlCloseTextareaRe.MatchString(s[lastOpen:]) {
			earliest = lastOpen
		}
	}
	// Unclosed <input ... or <meta ... without closing '>'
	if locs := htmlOpenTagPendingStartRe.FindAllStringIndex(s, -1); len(locs) > 0 {
		lastOpen := locs[len(locs)-1][0]
		if !strings.Contains(s[lastOpen:], ">") {
			if earliest < 0 || lastOpen < earliest {
				earliest = lastOpen
			}
		}
	}
	return earliest
}

func readBoundedLineSegment(br *bufio.Reader, maxSeg int) ([]byte, error) {
	var out []byte
	for len(out) < maxSeg {
		frag, err := br.ReadSlice('\n')
		out = append(out, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(out) >= maxSeg {
				return out, nil
			}
			continue
		}
		return out, err
	}
	return out, nil
}

func scrubTraceZipCtx(ctx context.Context, srcPath string, dst io.Writer, maxArchiveBytes, maxOutputBytes int64) error {
	f, err := openRegularNoFollow(srcPath)
	if err != nil {
		return fmt.Errorf("%w: open trace zip: %v", ErrScrubFailed, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat trace zip: %v", ErrScrubFailed, err)
	}
	if info.Size() > maxArchiveBytes {
		return fmt.Errorf("%w: trace zip exceeds %d byte limit", ErrFileTooLarge, maxArchiveBytes)
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return fmt.Errorf("%w: corrupt or invalid playwright_trace ZIP archive", ErrUnsupportedMediaType)
	}
	if err := validateTraceZipMetadata(zr); err != nil {
		return err
	}

	bw := &boundedWriter{w: dst, max: maxOutputBytes}
	zw := zip.NewWriter(bw)
	var totalUncompressed int64
	copyBuf := make([]byte, streamChunkSize)

	for _, entry := range zr.File {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				_ = zw.Close()
				return err
			}
		}
		isDir := entry.FileInfo().IsDir() || strings.HasSuffix(entry.Name, "/")
		if isDir {
			hdr := &zip.FileHeader{Name: entry.Name, Method: zip.Store}
			hdr.SetMode(os.ModeDir | 0o755)
			if _, wErr := zw.CreateHeader(hdr); wErr != nil {
				_ = zw.Close()
				return wrapScrubPassThrough(wErr)
			}
			continue
		}

		erc, err := entry.Open()
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("%w: open zip member %q: %v", ErrScrubFailed, entry.Name, err)
		}
		guarded := &zipMemberStreamReader{
			ctx:        ctx,
			src:        erc,
			memberName: entry.Name,
			compressed: entry.CompressedSize64,
			memberCap:  DefaultMaxTraceMemberUncompressedBytes,
			totalCap:   DefaultMaxTraceUncompressedBytes,
			totalSoFar: &totalUncompressed,
		}

		outHdr := &zip.FileHeader{
			Name:     entry.Name,
			Method:   zip.Deflate,
			Modified: entry.Modified,
		}
		outHdr.SetMode(0o644)
		ew, err := zw.CreateHeader(outHdr)
		if err != nil {
			_ = guarded.Close()
			_ = zw.Close()
			return wrapScrubPassThrough(err)
		}

		scrubErr := scrubTraceZipMemberStream(ctx, entry.Name, guarded, ew, copyBuf)
		_ = guarded.Close()
		if scrubErr != nil {
			_ = zw.Close()
			return wrapScrubPassThrough(scrubErr)
		}
	}

	if err := zw.Close(); err != nil {
		return wrapScrubPassThrough(err)
	}
	return nil
}

func scrubTraceZipMemberStream(ctx context.Context, memberName string, r io.Reader, w io.Writer, copyBuf []byte) error {
	ext := path.Ext(strings.ToLower(memberName))
	switch ext {
	case ".trace", ".network", ".stacks", ".jsonl":
		return scrubJSONLStream(ctx, r, w, DefaultMaxTraceMemberUncompressedBytes, DefaultMaxTraceMemberUncompressedBytes)
	case ".json", ".har":
		return scrubJSONStreamCtx(ctx, r, w, DefaultMaxTraceMemberUncompressedBytes, DefaultMaxTraceMemberUncompressedBytes)
	case ".html", ".xhtml", ".htm", ".xml", ".svg":
		return scrubDOMStreamCtx(ctx, r, w, DefaultMaxTraceMemberUncompressedBytes, DefaultMaxTraceMemberUncompressedBytes)
	case ".txt", ".log", ".csv", ".yaml", ".yml", ".js", ".mjs", ".cjs", ".css", ".sql", ".env", ".ini", ".conf", ".properties", ".md":
		return scrubTextStreamCtx(ctx, r, w, DefaultMaxTraceMemberUncompressedBytes, DefaultMaxTraceMemberUncompressedBytes)
	default:
		// Extensionless (e.g., Playwright resources/<sha1>) or unknown-extension members:
		// sniff up to 512 bytes safely instead of blindly assuming binary.
		return scrubSniffedTraceMember(ctx, r, w, copyBuf)
	}
}

func scrubSniffedTraceMember(ctx context.Context, r io.Reader, w io.Writer, copyBuf []byte) error {
	peek := make([]byte, traceSniffPeekBytes)
	n, err := io.ReadFull(r, peek)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	peek = peek[:n]
	if len(peek) == 0 {
		return nil
	}

	combined := io.MultiReader(bytes.NewReader(peek), r)
	// Recognized safe binary media/font/document formats are streamed unmodified to avoid corrupting evidence.
	if hasSafeBinaryMagic(peek) {
		_, copyErr := io.CopyBuffer(w, combined, copyBuf)
		return copyErr
	}

	// Non-binary UTF-8 content (JSON, HTML, XML, JS, CSS, plain text) MUST be scrubbed!
	if isPrintableUTF8Sample(peek) {
		if htmlSniffRe.Match(peek) {
			return scrubDOMStreamCtx(ctx, combined, w, DefaultMaxTraceMemberUncompressedBytes, DefaultMaxTraceMemberUncompressedBytes)
		}
		return scrubTextStreamCtx(ctx, combined, w, DefaultMaxTraceMemberUncompressedBytes, DefaultMaxTraceMemberUncompressedBytes)
	}

	// Unidentifiable non-UTF-8 / NUL payload without safe binary magic: fail closed.
	return fmt.Errorf("%w: unrecognized binary trace member without safe signature rejected (fail-closed)", ErrScrubFailed)
}

// ScrubArtifact reads srcPath safely (with O_NOFOLLOW | O_NONBLOCK | Nlink == 1), applies streaming
// fail-closed secret/HAR/trace/DOM scrubbing with full archive security parity, enforces maxBytes on
// both input and output, and writes sanitized output to dstPath (only when scrubbed == true).
func ScrubArtifact(
	evidenceType string,
	normMIME string,
	srcPath string,
	dstPath string,
	maxBytes int64,
) (scrubbed bool, err error) {
	scrubbed, _, _, err = scrubArtifactStreamWithContext(context.Background(), evidenceType, normMIME, srcPath, dstPath, maxBytes, maxBytes)
	return scrubbed, err
}

// ScrubArtifactWithContext runs ScrubArtifact honoring ctx cancellation.
func ScrubArtifactWithContext(
	ctx context.Context,
	evidenceType string,
	normMIME string,
	srcPath string,
	dstPath string,
	maxBytes int64,
) (scrubbed bool, err error) {
	scrubbed, _, _, err = scrubArtifactStreamWithContext(ctx, evidenceType, normMIME, srcPath, dstPath, maxBytes, maxBytes)
	return scrubbed, err
}

// scrubArtifactStreamWithContext performs single-pass streaming validation, scrubbing, output-bound
// enforcement, and final SHA-256/size computation.
func scrubArtifactStreamWithContext(
	ctx context.Context,
	evidenceType string,
	normMIME string,
	srcPath string,
	dstPath string,
	maxInputBytes int64,
	maxOutputBytes int64,
) (scrubbed bool, outSHA string, outSize int64, err error) {
	if ctx != nil {
		if cErr := ctx.Err(); cErr != nil {
			return false, "", 0, cErr
		}
	}
	if maxInputBytes <= 0 {
		maxInputBytes = DefaultMaxFileSizeBytes
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = DefaultMaxFileSizeBytes
	}

	switch evidenceType {
	case TypeScreenshot, TypeVideo:
		return false, "", 0, nil
	}

	dstFile, createErr := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- dstPath confined inside private staging dir
	if createErr != nil {
		return false, "", 0, fmt.Errorf("%w: create scrubbed output: %v", ErrScrubFailed, createErr)
	}
	cleanupDst := true
	defer func() {
		if cleanupDst {
			_ = dstFile.Close()
			_ = os.Remove(dstPath)
		}
	}()

	hasher := sha256.New()
	bw := &boundedWriter{w: io.MultiWriter(dstFile, hasher), max: maxOutputBytes}

	var sErr error
	if evidenceType == TypePlaywrightTrace {
		sErr = scrubTraceZipCtx(ctx, srcPath, bw, maxInputBytes, maxOutputBytes)
	} else {
		f, openErr := openRegularNoFollow(srcPath)
		if openErr != nil {
			return false, "", 0, fmt.Errorf("%w: open artifact for scrubbing: %v", ErrScrubFailed, openErr)
		}
		switch evidenceType {
		case TypeNetworkHAR, TypeZAPReport, TypeStaticScanJSON, TypeAuditLedger:
			sErr = scrubJSONStreamCtx(ctx, f, bw, maxInputBytes, maxOutputBytes)
		case TypeNucleiJSONL:
			sErr = scrubJSONLStream(ctx, f, bw, maxInputBytes, maxOutputBytes)
		case TypeConsoleLog, TypeExecutionLog, TypeExplorationLog:
			switch normMIME {
			case "application/json":
				sErr = scrubJSONStreamCtx(ctx, f, bw, maxInputBytes, maxOutputBytes)
			case "application/x-ndjson":
				sErr = scrubJSONLStream(ctx, f, bw, maxInputBytes, maxOutputBytes)
			default:
				sErr = scrubTextStreamCtx(ctx, f, bw, maxInputBytes, maxOutputBytes)
			}
		case TypeDOMSnapshot:
			sErr = scrubDOMStreamCtx(ctx, f, bw, maxInputBytes, maxOutputBytes)
		default:
			sErr = fmt.Errorf("%w: unsupported evidence_type %q for scrubbing", ErrScrubFailed, evidenceType)
		}
		_ = f.Close()
	}

	if sErr != nil {
		return false, "", 0, sErr
	}
	if err := dstFile.Sync(); err != nil {
		return false, "", 0, err
	}
	if err := dstFile.Close(); err != nil {
		return false, "", 0, err
	}
	cleanupDst = false
	return true, hex.EncodeToString(hasher.Sum(nil)), bw.written, nil
}
