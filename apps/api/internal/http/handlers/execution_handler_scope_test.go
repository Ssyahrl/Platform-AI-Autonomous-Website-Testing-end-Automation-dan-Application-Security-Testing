package handlers

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
)

func TestFormatScopeViolationMessage_SafeDiagnostics(t *testing.T) {
	t.Parallel()

	errPUT := fmt.Errorf("%w: secassessment: destructive action prohibited in SAFE_VALIDATION: mutating method \"PUT\" forbidden in SAFE_VALIDATION", execution.ErrScopeViolation)
	gotPUT := formatScopeViolationMessage(errPUT)
	if !strings.Contains(gotPUT, `mutating method "PUT" forbidden in SAFE_VALIDATION`) {
		t.Fatalf("expected actionable SAFE_VALIDATION message, got %q", gotPUT)
	}

	errActive := fmt.Errorf("%w: zap passive worker forbids allow_active_scan=true", execution.ErrScopeViolation)
	gotActive := formatScopeViolationMessage(errActive)
	if !strings.Contains(gotActive, "allow_active_scan=true") {
		t.Fatalf("expected actionable allow_active_scan message, got %q", gotActive)
	}

	errAuth := fmt.Errorf("%w: target authorization_status=\"revoked\" is not authorized", execution.ErrScopeViolation)
	gotAuth := formatScopeViolationMessage(errAuth)
	if !strings.Contains(gotAuth, "authorization status") {
		t.Fatalf("expected authorization message, got %q", gotAuth)
	}

	// Unknown internal details with secret-like payload must collapse to generic fallback without leaking.
	errUnknown := fmt.Errorf("%w: internal detail ghp_SECRETVALUE1234567890123456", execution.ErrScopeViolation)
	gotUnknown := formatScopeViolationMessage(errUnknown)
	if gotUnknown != "Execution violates authorized target scope policy" || strings.Contains(gotUnknown, "SECRETVALUE") {
		t.Fatalf("expected redacted generic fallback, got %q", gotUnknown)
	}
}
