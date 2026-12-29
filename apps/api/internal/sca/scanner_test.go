package sca

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha256File(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p) // #nosec G304 -- test helper reading fixture paths in t.TempDir/repo
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestOfflineSCAScannerEndToEndAndLimitations(t *testing.T) {
	seedDB := filepath.Join("..", "..", "..", "..", "workers", "source-audit", "rules", "sca-local-db.json")
	seedSHA := sha256File(t, seedDB)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	repo := t.TempDir()
	goMod := `module example.com/demo

go 1.23

require (
	golang.org/x/crypto v0.25.0
	github.com/safe/pkg v1.5.0 // indirect
)
`
	pkgLock := `{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": {"version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.20"},
    "node_modules/axios": {"version": "1.8.4"}
  }
}`
	reqTxt := "requests==2.31.0\nurllib3==2.2.3\n"
	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte(goMod), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(pkgLock), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "requirements.txt"), []byte(reqTxt), 0o600)
	// Symlink must never be followed.
	outside := filepath.Join(t.TempDir(), "go.mod")
	_ = os.WriteFile(outside, []byte("module evil\nrequire golang.org/x/crypto v0.1.0\n"), 0o600)
	_ = os.Symlink(outside, filepath.Join(repo, "evil-link"))

	beforeGoMod := sha256File(t, filepath.Join(repo, "go.mod"))
	res, err := ScanRepository(ScanOptions{
		RepoDir:          repo,
		VulnDBPath:       seedDB,
		ExpectedDBSHA256: seedSHA,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("ScanRepository: %v", err)
	}
	if !res.OfflineOnly || !res.ReadOnly {
		t.Fatalf("expected offline_only=true read_only=true, got %+v", res)
	}
	if res.DBMetadata.Status != DBStatusValid || res.DBMetadata.SHA256 != seedSHA {
		t.Fatalf("unexpected DBMetadata: %+v", res.DBMetadata)
	}
	if len(res.Findings) != 3 {
		t.Fatalf("expected 3 findings (crypto, lodash, requests), got %d: %+v", len(res.Findings), res.Findings)
	}
	if res.ResultSHA256 == "" {
		t.Fatal("expected non-empty result_sha256")
	}
	// Verify repo was never modified.
	if after := sha256File(t, filepath.Join(repo, "go.mod")); after != beforeGoMod {
		t.Fatal("repository manifest was modified during read-only scan")
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "NOT provide full OSV or Trivy") {
		t.Fatalf("expected honest coverage limitation, got %v", res.Limitations)
	}

	// Missing DB -> INCOMPLETE_DB_UNAVAILABLE (never claims safe).
	resNoDB, err := ScanRepository(ScanOptions{RepoDir: repo, VulnDBPath: filepath.Join(t.TempDir(), "missing.json"), Now: now})
	if err != nil {
		t.Fatalf("ScanRepository missing DB: %v", err)
	}
	if resNoDB.Status != ScanStatusIncompleteDBUnavailable || resNoDB.DBMetadata.Status != DBStatusUnavailable {
		t.Fatalf("missing DB must report INCOMPLETE_DB_UNAVAILABLE, got %+v", resNoDB)
	}

	// Checksum mismatch -> CHECKSUM_MISMATCH.
	resBadSHA, err := ScanRepository(ScanOptions{RepoDir: repo, VulnDBPath: seedDB, ExpectedDBSHA256: strings.Repeat("0", 64), Now: now})
	if err != nil {
		t.Fatalf("ScanRepository bad checksum: %v", err)
	}
	if resBadSHA.Status != ScanStatusIncompleteDBUnavailable || resBadSHA.DBMetadata.Status != DBStatusChecksumMismatch {
		t.Fatalf("bad checksum must report CHECKSUM_MISMATCH, got %+v", resBadSHA)
	}

	// Stale DB -> INCOMPLETE_DB_STALE.
	resStale, err := ScanRepository(ScanOptions{RepoDir: repo, VulnDBPath: seedDB, ExpectedDBSHA256: seedSHA, Now: now.Add(90 * 24 * time.Hour)})
	if err != nil {
		t.Fatalf("ScanRepository stale DB: %v", err)
	}
	if resStale.Status != ScanStatusIncompleteDBStale || !resStale.DBMetadata.Stale {
		t.Fatalf("stale DB must report INCOMPLETE_DB_STALE, got %+v", resStale)
	}
}
