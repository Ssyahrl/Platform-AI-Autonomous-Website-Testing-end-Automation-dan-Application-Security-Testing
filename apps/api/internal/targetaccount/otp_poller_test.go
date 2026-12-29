package targetaccount

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestExtractAndPollSandboxOTP(t *testing.T) {
	t.Parallel()
	code, link, ok := ExtractOTPFromText("Your verification code is 482913. Or open https://app.example.test/verify?token=abc123")
	if !ok || code != "482913" || link != "https://app.example.test/verify?token=abc123" {
		t.Fatalf("unexpected OTP parse: code=%q link=%q ok=%v", code, link, ok)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/messages" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"messages": []map[string]any{
				{
					"To":      "qa-auto@sentriq.test",
					"Subject": "Verify your account",
					"Snippet": "Enter OTP 918273 to continue",
				},
			},
		})
	}))
	defer srv.Close()

	res, err := PollSandboxOTP(context.Background(), srv.Client(), "mailpit", srv.URL, "", "qa-auto@sentriq.test", 3*time.Second)
	if err != nil {
		t.Fatalf("PollSandboxOTP failed: %v", err)
	}
	if res.Code != "918273" {
		t.Fatalf("expected code 918273, got %q", res.Code)
	}
}
