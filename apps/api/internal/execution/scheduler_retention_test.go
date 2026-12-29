package execution_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
)

func TestLifecycleScheduler_RunsEvidenceRetentionSweeper(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	storageDir := t.TempDir()
	seed := seedApprovedAutomationPlan(t, ctx, h, "sched-ret")
	job := enqueuePrimaryJob(t, ctx, h, seed)
	projID := seed.ProjectID
	content := []byte("scheduler-expired-blob")
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	relPath := fmt.Sprintf("blobs/%s/%s/%s", projID, digest[:2], digest)
	fullPath := filepath.Join(storageDir, relPath)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(fullPath, content, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	var resultID string
	if err := h.db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome)
VALUES ($1::uuid, $2::uuid, 'Passed')
RETURNING id::text`, projID, job.ID).Scan(&resultID); err != nil {
		t.Fatalf("insert result: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
INSERT INTO evidence (project_id, execution_result_id, evidence_type, storage_path, file_name, mime_type, size_bytes, sha256_digest, created_at)
VALUES ($1::uuid, $2::uuid, 'execution_log', $3, 'old.log', 'text/plain', $4, $5, NOW() - interval '40 days')`,
		projID, resultID, relPath, len(content), digest); err != nil {
		t.Fatalf("insert evidence: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sched, err := execution.NewLifecycleScheduler(
		h.execSvc,
		h.execRepo,
		nil,
		execution.SchedulerConfig{
			ApprovalSweepInterval:  10 * time.Second,
			StaleReapInterval:      10 * time.Second,
			OrphanReapInterval:     10 * time.Second,
			RetentionSweepInterval: 1 * time.Second,
		},
		logger,
		execution.WithEvidenceRetentionSweeper(h.db, storageDir, 30),
	)
	if err != nil {
		t.Fatalf("NewLifecycleScheduler: %v", err)
	}
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sched.Stats().RetentionDeletedFiles >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	sched.Wait()

	if sched.Stats().RetentionSweepRuns < 1 || sched.Stats().RetentionDeletedFiles < 1 {
		t.Fatalf("expected retention sweeper to run and delete expired blob, stats=%+v", sched.Stats())
	}
	if _, err := os.Stat(fullPath); !os.IsNotExist(err) {
		t.Fatalf("expected expired blob removed by scheduler, stat err=%v", err)
	}
}
