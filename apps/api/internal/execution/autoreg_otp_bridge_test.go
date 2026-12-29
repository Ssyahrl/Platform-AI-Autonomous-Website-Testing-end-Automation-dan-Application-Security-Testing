package execution

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestStageSandboxOTPForExecution(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"messages": []map[string]any{
				{"To": "bot@sentriq.test", "Snippet": "Verification code: 654321"},
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	path, err := StageSandboxOTPForExecution(context.Background(), srv.Client(), "mailpit", srv.URL, "", "bot@sentriq.test", dir, 3*time.Second)
	if err != nil {
		t.Fatalf("StageSandboxOTPForExecution failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read otp.json: %v", err)
	}
	var got StagedOTPPayload
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal otp.json: %v", err)
	}
	if got.Code != "654321" {
		t.Fatalf("expected 654321, got %q", got.Code)
	}
}
