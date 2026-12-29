package execution

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/targetaccount"
)

// StagedOTPPayload is written atomically with mode 0400 into the worker control directory.
// Values MUST NEVER be logged or persisted in audit metadata.
type StagedOTPPayload struct {
	Code             string `json:"code,omitempty"`
	VerificationLink string `json:"verification_link,omitempty"`
	StagedAtUTC      string `json:"staged_at_utc"`
	ExpiresAtUTC     string `json:"expires_at_utc"`
}

// StageSandboxOTPForExecution polls an authorized project test_email_provider via
// targetaccount.PollSandboxOTP (SSRF-guarded client) and atomically writes otp.json (0400)
// into controlDir so registration-executor.ts can clear email verification without bypass.
func StageSandboxOTPForExecution(
	ctx context.Context,
	client *http.Client,
	providerKind string,
	baseURL string,
	bearerToken string,
	recipient string,
	controlDir string,
	timeout time.Duration,
) (string, error) {
	if client == nil {
		return "", errors.New("autoreg otp bridge: SSRF-safe HTTP client required")
	}
	res, err := targetaccount.PollSandboxOTP(ctx, client, providerKind, baseURL, bearerToken, recipient, timeout)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(controlDir, 0o750); err != nil {
		return "", fmt.Errorf("create otp control dir: %w", err)
	}
	now := time.Now().UTC()
	payload := StagedOTPPayload{
		Code:             res.Code,
		VerificationLink: res.VerificationLink,
		StagedAtUTC:      now.Format(time.RFC3339),
		ExpiresAtUTC:     now.Add(5 * time.Minute).Format(time.RFC3339),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	tmpPath := filepath.Join(controlDir, ".otp.json.tmp")
	finalPath := filepath.Join(controlDir, "otp.json")
	if err := os.WriteFile(tmpPath, raw, 0o400); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return finalPath, nil
}
