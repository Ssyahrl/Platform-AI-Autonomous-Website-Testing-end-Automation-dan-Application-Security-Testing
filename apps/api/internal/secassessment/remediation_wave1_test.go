package secassessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

func TestContradictionGuard_SQLiAndSSRF(t *testing.T) {
	t.Parallel()
	sqliEntry := &vulnintel.VulnerabilityEntry{
		VulnerabilityID:     "VULN-WEB-SQLI",
		WeaknessIdentifiers: []vulnintel.FrameworkMapping{{Framework: vulnintel.FrameworkCWE, Identifier: "CWE-89"}},
	}
	ssrfEntry := &vulnintel.VulnerabilityEntry{
		VulnerabilityID:     "VULN-WEB-SSRF",
		WeaknessIdentifiers: []vulnintel.FrameworkMapping{{Framework: vulnintel.FrameworkCWE, Identifier: "CWE-918"}},
	}

	// Contradictory parameterized SQLi MUST be blocked.
	if blocked, rsn := detectEvidenceContradiction(EnrichedFinding{
		RawFinding: AssessmentFinding{Description: "Endpoint uses parameterized query with bound placeholders ($1)"},
	}, sqliEntry); !blocked || rsn == "" {
		t.Fatalf("expected parameterized SQLi contradiction blocked, got blocked=%v rsn=%q", blocked, rsn)
	}
	// Real SQL syntax error MUST NOT be blocked even if text mentions parameterized query.
	if blocked, _ := detectEvidenceContradiction(EnrichedFinding{
		RawFinding: AssessmentFinding{EvidenceSnippet: "ERROR: syntax error at or near union select; expected parameterized query"},
	}, sqliEntry); blocked {
		t.Fatal("expected SQL syntax error signal NOT blocked")
	}

	// Contradictory SSRF with strict static allowlist MUST be blocked.
	if blocked, rsn := detectEvidenceContradiction(EnrichedFinding{
		RawFinding: AssessmentFinding{Description: "Fetcher enforces strict static allowlist; egress proxy blocked request"},
	}, ssrfEntry); !blocked || rsn == "" {
		t.Fatalf("expected static-allowlist SSRF contradiction blocked, got blocked=%v rsn=%q", blocked, rsn)
	}
	// Real metadata endpoint SSRF evidence MUST NOT be blocked.
	if blocked, _ := detectEvidenceContradiction(EnrichedFinding{
		RawFinding: AssessmentFinding{EvidenceSnippet: "Fetched http://169.254.169.254/latest/meta-data/ despite allowlist"},
	}, ssrfEntry); blocked {
		t.Fatal("expected metadata SSRF evidence NOT blocked")
	}
}

func TestNewLocalFSBlobVerifier_DetectsDiskTampering(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	store, err := evidence.NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	payload := []byte("immutable-evidence-content")
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	projID := "11111111-1111-4111-8111-111111111111"
	execID := "22222222-2222-4222-8222-222222222222"
	if _, err := store.Stage(context.Background(), projID, execID, "ev.txt", "console_log", "text/plain", expectedHex, int64(len(payload)+16), bytes.NewReader(payload)); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	stored, err := store.Promote(context.Background(), projID, execID, "ev.txt", expectedHex)
	if err != nil {
		t.Fatalf("Promote: %v", err)
	}

	verifier := NewLocalFSBlobVerifier(store)
	if err := verifier(context.Background(), stored.StoragePath, expectedHex); err != nil {
		t.Fatalf("expected intact blob accepted, got %v", err)
	}
	fullPath := filepath.Join(root, filepath.FromSlash(stored.StoragePath))
	if err := os.WriteFile(fullPath, []byte("tampered-evidence-content"), 0o600); err != nil {
		t.Fatalf("tamper WriteFile: %v", err)
	}
	if err := verifier(context.Background(), stored.StoragePath, expectedHex); err == nil {
		t.Fatal("expected tampered blob on disk to fail integrity verification")
	}
}
