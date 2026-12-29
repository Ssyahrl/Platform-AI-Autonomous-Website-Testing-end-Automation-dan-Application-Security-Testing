package execution_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/targetaccount"
)

func TestMailpitAutoOTP_EndToEndBridgeToRealWorkerConsumer(t *testing.T) {
	// 1. Real Mailpit-compatible HTTP API with ISO timestamp ("2026") preceding the real OTP ("839204").
	mailpit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/messages" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total": 1,
			"messages": [{
				"ID": "msg-001",
				"Created": "2026-12-23T05:00:00Z",
				"To": [{"Address": "qa-autoreg@dummy-shop.lab"}],
				"Subject": "Verify your account",
				"Snippet": "Your verification code is 839204. Expires in 5 minutes."
			}]
		}`))
	}))
	defer mailpit.Close()

	// Verify OTPResult JSON marshaling redacts Code and VerificationLink (zero leakage to logs/audit).
	resJSON, err := json.Marshal(targetaccount.OTPResult{
		Code:             "839204",
		VerificationLink: "http://dummy-shop.lab:3000/verify?token=SECRET999",
		Subject:          "Verify your account",
		ProviderKind:     "mailpit",
	})
	if err != nil {
		t.Fatalf("marshal OTPResult: %v", err)
	}
	if strings.Contains(string(resJSON), "839204") || strings.Contains(string(resJSON), "SECRET999") {
		t.Fatalf("OTPResult leaked secret values in JSON: %s", string(resJSON))
	}

	// 2. Stage otp.json via the real backend bridge.
	ctrlDir := t.TempDir()
	otpPath, err := execution.StageSandboxOTPForExecution(
		context.Background(),
		mailpit.Client(),
		"mailpit",
		mailpit.URL,
		"",
		"qa-autoreg@dummy-shop.lab",
		ctrlDir,
		5*time.Second,
	)
	if err != nil {
		t.Fatalf("StageSandboxOTPForExecution: %v", err)
	}

	st, err := os.Lstat(otpPath)
	if err != nil {
		t.Fatalf("lstat otp.json: %v", err)
	}
	if st.Mode().Perm() != 0o400 {
		t.Fatalf("expected 0400 perms on otp.json, got %o", st.Mode().Perm())
	}

	raw, err := os.ReadFile(otpPath)
	if err != nil {
		t.Fatalf("read otp.json: %v", err)
	}
	var payload execution.StagedOTPPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal otp.json: %v", err)
	}
	if payload.Code != "839204" {
		t.Fatalf("expected real OTP 839204 (not timestamp year 2026), got %q", payload.Code)
	}

	// 3. Consume otp.json through the ACTUAL exported readAndValidateStagedOTP helper in dist/registration-executor.js.
	distPath := filepath.Join("..", "..", "..", "..", "workers", "automation-playwright", "dist", "registration-executor.js")
	if _, err := os.Stat(distPath); err != nil {
		t.Skipf("dist/registration-executor.js not built: %v", err)
	}
	cmd := exec.Command("node", "-e", `
		const { readAndValidateStagedOTP } = require(process.argv[1]);
		const r = readAndValidateStagedOTP(process.argv[2], "http://dummy-shop.lab:3000");
		console.log(JSON.stringify(r));
		if (!r.accepted || r.kind !== "code" || r.code !== "839204") process.exit(2);
	`, distPath, otpPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("real worker OTP consumer failed: %v output=%s", err, string(out))
	}

	// 4. Test verification link extraction via Mailpit -> same-origin accepted / cross-origin rejected by real consumer.
	mailpitLink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total": 1,
			"messages": [{
				"ID": "msg-002",
				"Created": "2026-12-23T05:00:00Z",
				"To": [{"Address": "qa-link@dummy-shop.lab"}],
				"Subject": "Confirm account",
				"Snippet": "Click http://dummy-shop.lab:3000/verify?token=abc123 to activate."
			}]
		}`))
	}))
	defer mailpitLink.Close()

	linkCtrlDir := t.TempDir()
	linkOTPPath, err := execution.StageSandboxOTPForExecution(
		context.Background(),
		mailpitLink.Client(),
		"mailpit",
		mailpitLink.URL,
		"",
		"qa-link@dummy-shop.lab",
		linkCtrlDir,
		5*time.Second,
	)
	if err != nil {
		t.Fatalf("StageSandboxOTPForExecution (link): %v", err)
	}
	linkCmd := exec.Command("node", "-e", `
		const { readAndValidateStagedOTP } = require(process.argv[1]);
		const ok = readAndValidateStagedOTP(process.argv[2], "http://dummy-shop.lab:3000");
		const bad = readAndValidateStagedOTP(process.argv[2], "http://other.lab:3000");
		if (!ok.accepted || ok.kind !== "link") process.exit(3);
		if (bad.accepted || bad.reason !== "cross_origin_link_rejected") process.exit(4);
	`, distPath, linkOTPPath)
	if out, err := linkCmd.CombinedOutput(); err != nil {
		t.Fatalf("real worker link origin test failed: %v output=%s", err, string(out))
	}
}
