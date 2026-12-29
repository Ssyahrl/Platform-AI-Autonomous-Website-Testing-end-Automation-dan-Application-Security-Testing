package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestSweepExpiredEvidence_RejectsNilDB(t *testing.T) {
	t.Parallel()
	_, err := SweepExpiredEvidence(context.Background(), nil, t.TempDir(), 30, time.Now().UTC())
	if err == nil {
		t.Fatal("expected error when db is nil")
	}
}

func TestSweepExpiredEvidence_RetentionAndFilesystemSafety(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SENTRIQ_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("SENTRIQ_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	storageDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "precious.txt")
	if err := os.WriteFile(outsideTarget, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}

	var userID, projID, targetID, planID, approvalID, jobID, resultID string
	email := "retention-test-" + time.Now().Format("20060102150405.000000") + "@sentriq.local"
	if err := db.QueryRowContext(ctx, `
INSERT INTO users (email, full_name, password_hash, role, account_status, is_owner)
VALUES ($1, 'Retention Tester', 'hash', 'qa_engineer', 'active', false)
RETURNING id::text`, email).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM execution_jobs WHERE project_id = $1::uuid`, projID)
		_, _ = db.ExecContext(ctx, `DELETE FROM projects WHERE id = $1::uuid`, projID)
		_, _ = db.ExecContext(ctx, `DELETE FROM audit_logs WHERE actor_id = $1::uuid`, userID)
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1::uuid`, userID)
	}()

	if err := db.QueryRowContext(ctx, `
INSERT INTO projects (name, description, status, created_by)
VALUES ('Retention Test Proj', 'desc', 'active', $1::uuid) RETURNING id::text`, userID).Scan(&projID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
VALUES ($1::uuid, 'web_url', 'Lab', 'http://127.0.0.1:9999', 'declared_authorized') RETURNING id::text`, projID).Scan(&targetID); err != nil {
		t.Fatalf("insert project_target: %v", err)
	}
	planHash := strings.Repeat("a", 64)
	if err := db.QueryRowContext(ctx, `
INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
VALUES ($1::uuid, $2::uuid, 'Plan', 'automation', 'functional', '["playwright"]'::jsonb, '{}'::jsonb, $3, 'ready', $4::uuid)
RETURNING id::text`, projID, targetID, planHash, userID).Scan(&planID); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at)
VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + interval '24 hours')
RETURNING id::text`, projID, planID, planHash, userID).Scan(&approvalID); err != nil {
		t.Fatalf("insert approval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', 'Completed', $5::uuid)
RETURNING id::text`, projID, planID, approvalID, planHash, userID).Scan(&jobID); err != nil {
		t.Fatalf("insert job: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome)
VALUES ($1::uuid, $2::uuid, 'Passed')
RETURNING id::text`, projID, jobID).Scan(&resultID); err != nil {
		t.Fatalf("insert result: %v", err)
	}

	makeBlob := func(label string, content []byte) (relPath, fullPath, digest string) {
		sum := sha256.Sum256(content)
		digest = hex.EncodeToString(sum[:])
		relPath = fmt.Sprintf("blobs/%s/%s/%s", projID, digest[:2], digest)
		fullPath = filepath.Join(storageDir, relPath)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", label, err)
		}
		return relPath, fullPath, digest
	}

	insertEv := func(name, relPath, digest string, createdAt time.Time) {
		if _, err := db.ExecContext(ctx, `
INSERT INTO evidence (project_id, execution_result_id, evidence_type, storage_path, file_name, mime_type, size_bytes, sha256_digest, created_at)
VALUES ($1::uuid, $2::uuid, 'execution_log', $3, $4, 'text/plain', 10, $5, $6)`,
			projID, resultID, relPath, name, digest, createdAt); err != nil {
			t.Fatalf("insert evidence %s: %v", name, err)
		}
	}

	now := time.Now().UTC()
	oldTime := now.Add(-31 * 24 * time.Hour)
	freshTime := now.Add(-5 * 24 * time.Hour)

	// 1. Expired regular blob -> MUST be deleted
	expRel, expFull, expDigest := makeBlob("expired", []byte("expired-artifact"))
	if err := os.WriteFile(expFull, []byte("expired-artifact"), 0o600); err != nil {
		t.Fatalf("write expired: %v", err)
	}
	insertEv("expired.log", expRel, expDigest, oldTime)

	// 2. Non-expired regular blob -> MUST be preserved
	keepRel, keepFull, keepDigest := makeBlob("fresh", []byte("fresh-artifact"))
	if err := os.WriteFile(keepFull, []byte("fresh-artifact"), 0o600); err != nil {
		t.Fatalf("write fresh: %v", err)
	}
	insertEv("fresh.log", keepRel, keepDigest, freshTime)

	// 3. Expired symlink escaping storageDir -> MUST be skipped, target intact
	symRel, symFull, symDigest := makeBlob("symlink", []byte("symlink-marker"))
	if err := os.Symlink(outsideTarget, symFull); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	insertEv("sym.log", symRel, symDigest, oldTime)

	// 4. Expired hardlink -> MUST be skipped, external target intact
	hlRel, hlFull, hlDigest := makeBlob("hardlink", []byte("hardlink-marker"))
	if err := os.Link(outsideTarget, hlFull); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	insertEv("hl.log", hlRel, hlDigest, oldTime)

	// 5. Non-blob relative path -> MUST be skipped (rejected by permanentBlobPathRegex)
	_, _, badDigest := makeBlob("badpath", []byte("badpath-marker"))
	badFile := filepath.Join(storageDir, "staging", "keep.log")
	if err := os.MkdirAll(filepath.Dir(badFile), 0o700); err != nil {
		t.Fatalf("mkdir staging: %v", err)
	}
	if err := os.WriteFile(badFile, []byte("keep-staging"), 0o600); err != nil {
		t.Fatalf("write staging: %v", err)
	}
	insertEv("badpath.log", "staging/keep.log", badDigest, oldTime)

	// 6. Missing blob on disk -> MUST be skipped cleanly
	missRel, _, missDigest := makeBlob("missing", []byte("missing-marker"))
	insertEv("miss.log", missRel, missDigest, oldTime)

	rep, err := SweepExpiredEvidence(ctx, db, storageDir, 30, now)
	if err != nil {
		t.Fatalf("SweepExpiredEvidence: %v", err)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected retention errors: %v", rep.Errors)
	}
	if rep.DeletedFiles != 1 {
		t.Fatalf("expected exactly 1 deleted file, got %+v", rep)
	}
	if rep.SkippedFiles != 4 {
		t.Fatalf("expected 4 skipped files (symlink, hardlink, badpath, missing), got %+v", rep)
	}
	if _, err := os.Stat(expFull); !os.IsNotExist(err) {
		t.Fatalf("expected expired blob deleted, stat err=%v", err)
	}
	if _, err := os.Stat(keepFull); err != nil {
		t.Fatalf("expected fresh blob preserved, stat err=%v", err)
	}
	if _, err := os.Stat(badFile); err != nil {
		t.Fatalf("expected non-blob path preserved, stat err=%v", err)
	}
	if data, err := os.ReadFile(outsideTarget); err != nil || string(data) != "keep-me" {
		t.Fatalf("outside target damaged: data=%q err=%v", string(data), err)
	}
	if _, err := os.Lstat(symFull); err != nil {
		t.Fatalf("expected symlink skipped (still present), err=%v", err)
	}
	if _, err := os.Lstat(hlFull); err != nil {
		t.Fatalf("expected hardlink skipped (still present), err=%v", err)
	}
}
