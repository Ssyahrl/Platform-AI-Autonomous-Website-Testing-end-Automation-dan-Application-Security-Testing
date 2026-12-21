package lease

import (
	"encoding/base64"
	"strings"
)

// ParseProxyAuthorization extracts (executionID, rawToken) from HTTP Proxy-Authorization
// without ever trusting credentials embedded in proxy URLs.
// Supported schemes:
//   - Basic base64("<execution_id>:<token>") (standard HTTP_PROXY / Playwright / curl client auth)
//   - Bearer "<execution_id>:<token>" (explicit header auth from 0400 token file)
func ParseProxyAuthorization(headerVal string) (string, string, bool) {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return "", "", false
	}
	spaceIdx := strings.IndexByte(trimmed, ' ')
	if spaceIdx <= 0 {
		return "", "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(trimmed[:spaceIdx]))
	payload := strings.TrimSpace(trimmed[spaceIdx+1:])
	if payload == "" {
		return "", "", false
	}

	switch scheme {
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return "", "", false
		}
		execID, token, ok := splitCredPair(string(decoded))
		return execID, token, ok
	case "bearer":
		return splitCredPair(payload)
	default:
		return "", "", false
	}
}

func splitCredPair(raw string) (string, string, bool) {
	colonIdx := strings.IndexByte(raw, ':')
	if colonIdx <= 0 || colonIdx >= len(raw)-1 {
		return "", "", false
	}
	execID, ok := normalizeUUID(raw[:colonIdx])
	if !ok {
		return "", "", false
	}
	token := raw[colonIdx+1:]
	if len(token) < 16 || strings.ContainsAny(token, " \t\r\n:") {
		return "", "", false
	}
	return execID, token, true
}
