package targetaccount

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var (
	otpCodeRe = regexp.MustCompile(`\b([0-9]{4,8})\b`)
	otpLinkRe = regexp.MustCompile(`https?://[^\s"'<>]+(?:verify|confirm|activate|token=)[^\s"'<>]*`)
)

// OTPResult holds an extracted verification code or link from an authorized sandbox email provider.
// Values MUST be delivered only to the worker tmpfs/control channel and NEVER logged verbatim.
type OTPResult struct {
	Code             string `json:"-"`
	VerificationLink string `json:"-"`
	Subject          string `json:"subject"`
	ProviderKind     string `json:"provider_kind"`
}

// ExtractOTPFromText parses a verification code (4-8 digits) or verification link from email text.
func ExtractOTPFromText(text string) (code, link string, found bool) {
	if m := otpLinkRe.FindString(text); m != "" {
		link = strings.TrimRight(m, ".,;)")
	}
	if m := otpCodeRe.FindStringSubmatch(text); len(m) == 2 {
		code = m[1]
	}
	return code, link, code != "" || link != ""
}

// PollSandboxOTP queries a configured read-only Mailpit/Mailhog/sandbox_webhook endpoint
// using the caller-provided SSRF-guarded HTTP client and extracts the latest OTP for recipient.
func PollSandboxOTP(
	ctx context.Context,
	client *http.Client,
	providerKind string,
	baseURL string,
	bearerToken string,
	recipient string,
	timeout time.Duration,
) (OTPResult, error) {
	if client == nil {
		return OTPResult{}, errors.New("otp poller: SSRF-safe HTTP client is required")
	}
	kind := strings.ToLower(strings.TrimSpace(providerKind))
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	if base == "" || rcpt == "" {
		return OTPResult{}, errors.New("otp poller: baseURL and recipient are required")
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	var apiURL string
	switch kind {
	case "mailpit":
		apiURL = base + "/api/v1/messages?limit=10"
	case "mailhog":
		apiURL = base + "/api/v2/messages?limit=10"
	case "sandbox_webhook":
		apiURL = base
	default:
		return OTPResult{}, fmt.Errorf("otp poller: unsupported provider_kind %q", kind)
	}

	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		res, found, err := fetchOnceOTP(pollCtx, client, kind, apiURL, bearerToken, rcpt)
		if found {
			return res, nil
		}
		if err != nil && pollCtx.Err() != nil {
			return OTPResult{}, err
		}
		select {
		case <-pollCtx.Done():
			return OTPResult{}, fmt.Errorf("otp poller: timed out waiting for verification email for %s", rcpt)
		case <-ticker.C:
		}
	}
}

func fetchOnceOTP(ctx context.Context, client *http.Client, kind, apiURL, bearerToken, rcpt string) (OTPResult, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return OTPResult{}, false, err
	}
	if strings.TrimSpace(bearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
	}
	resp, err := client.Do(req)
	if err != nil {
		return OTPResult{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OTPResult{}, false, fmt.Errorf("otp poller: provider returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return OTPResult{}, false, err
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		code, link, ok := ExtractOTPFromText(string(body))
		if ok {
			return OTPResult{Code: code, VerificationLink: link, ProviderKind: kind}, true, nil
		}
		return OTPResult{}, false, nil
	}

	rawStr := string(body)
	if !strings.Contains(strings.ToLower(rawStr), rcpt) {
		return OTPResult{}, false, nil
	}

	// Prefer extracting from structured Mailpit/Mailhog message content fields so JSON metadata
	// such as ISO timestamps ("2026-12-23") is never mistaken for an OTP code.
	candidates := extractEmailTextCandidates(payload, rcpt)
	for _, cand := range candidates {
		if code, link, ok := ExtractOTPFromText(cand.text); ok {
			return OTPResult{
				Code:             code,
				VerificationLink: link,
				Subject:          cand.subject,
				ProviderKind:     kind,
			}, true, nil
		}
	}

	code, link, ok := ExtractOTPFromText(rawStr)
	if !ok {
		return OTPResult{}, false, nil
	}
	return OTPResult{
		Code:             code,
		VerificationLink: link,
		ProviderKind:     kind,
	}, true, nil
}

type emailCandidate struct {
	subject string
	text    string
}

func extractEmailTextCandidates(payload map[string]any, rcpt string) []emailCandidate {
	var out []emailCandidate
	addList := func(raw any) {
		arr, ok := raw.([]any)
		if !ok {
			return
		}
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			b, _ := json.Marshal(m)
			if !strings.Contains(strings.ToLower(string(b)), rcpt) {
				continue
			}
			var parts []string
			subj := ""
			for _, k := range []string{"Snippet", "snippet", "Text", "text", "HTML", "html", "Body", "body"} {
				if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, s)
				}
			}
			if contentMap, ok := m["Content"].(map[string]any); ok {
				if s, ok := contentMap["Body"].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, s)
				}
				if hdrs, ok := contentMap["Headers"].(map[string]any); ok {
					if sArr, ok := hdrs["Subject"].([]any); ok && len(sArr) > 0 {
						if s, ok := sArr[0].(string); ok {
							subj = s
						}
					}
				}
			}
			if subj == "" {
				if s, ok := m["Subject"].(string); ok {
					subj = s
				} else if s, ok := m["subject"].(string); ok {
					subj = s
				}
			}
			if subj != "" {
				parts = append(parts, subj)
			}
			if len(parts) > 0 {
				out = append(out, emailCandidate{
					subject: subj,
					text:    strings.Join(parts, "\n"),
				})
			}
		}
	}
	if msgs, ok := payload["messages"]; ok {
		addList(msgs)
	}
	if items, ok := payload["items"]; ok {
		addList(items)
	}
	return out
}
