package database_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/database"
)

func assertColumnExists(ctx context.Context, t *testing.T, db *sql.DB, table, column string, want bool) {
	t.Helper()
	var exists bool
	err := db.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
		)`,
		table, column,
	).Scan(&exists)
	if err != nil {
		t.Fatalf("check column %s.%s existence: %v", table, column, err)
	}
	if exists != want {
		t.Fatalf("column %s.%s exists=%v, want %v", table, column, exists, want)
	}
}

func assertIndexExists(ctx context.Context, t *testing.T, db *sql.DB, indexName string, want bool) {
	t.Helper()
	var exists bool
	err := db.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE schemaname = 'public' AND indexname = $1
		)`,
		indexName,
	).Scan(&exists)
	if err != nil {
		t.Fatalf("check index %s existence: %v", indexName, err)
	}
	if exists != want {
		t.Fatalf("index %s exists=%v, want %v", indexName, exists, want)
	}
}

func TestMigration00011ExecutionJobsExtension(t *testing.T) {
	dsn, db := setupIsolatedMigrationDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Verify columns and index exist after goose up.
	for _, col := range []string{"frozen_test_cases", "worker_id", "last_heartbeat_at", "failure_classification"} {
		assertColumnExists(ctx, t, db, "execution_jobs", col, true)
	}
	assertIndexExists(ctx, t, db, "idx_exec_jobs_active_heartbeat", true)

	// 2. Seed valid project -> target -> plan -> approved approval -> execution_job.
	var userID, projID, targetID, planID, approvalID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, role, account_status)
		 VALUES ('mig011@sentriq.local', 'Mig 011 User', 'qa_engineer', 'active') RETURNING id::text`,
	).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Mig 011 Project') RETURNING id::text`,
		userID,
	).Scan(&projID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		 VALUES ($1, 'Mig 011 Target', 'web_url', 'https://app.example.test', 'declared_authorized') RETURNING id::text`,
		projID,
	).Scan(&targetID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	planHash := "1111111111111111111111111111111111111111111111111111111111111111"
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, status, created_by)
		 VALUES ($1, $2, 'Mig 011 Plan', 'automation', 'functional', $3, 'ready', $4) RETURNING id::text`,
		projID, targetID, planHash, userID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		 VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + INTERVAL '24 hours', 1) RETURNING id::text`,
		projID, planID, planHash, userID,
	).Scan(&approvalID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}

	// Default frozen_test_cases=[] and NULL runtime metadata work cleanly.
	var jobID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1, $2, $3, $4, 'automation', 'playwright', $5) RETURNING id::text`,
		projID, planID, approvalID, planHash, userID,
	).Scan(&jobID); err != nil {
		t.Fatalf("insert execution_job with 00011 defaults: %v", err)
	}

	// 3. Reject non-array frozen_test_cases (object, string, number).
	for _, badJSON := range []string{`{}`, `"text"`, `123`, `true`} {
		if _, err := db.ExecContext(ctx,
			`UPDATE execution_jobs SET frozen_test_cases = $1::jsonb WHERE id = $2`,
			badJSON, jobID,
		); err == nil {
			t.Fatalf("expected chk_exec_jobs_frozen_test_cases_array to reject %s", badJSON)
		}
	}

	// Accept valid frozen_test_cases JSON array.
	if _, err := db.ExecContext(ctx,
		`UPDATE execution_jobs SET frozen_test_cases = '[{"id":"tc-1","title":"Login"}]'::jsonb WHERE id = $1`,
		jobID,
	); err != nil {
		t.Fatalf("update valid frozen_test_cases array: %v", err)
	}

	// 4. Validate worker_id non-empty check.
	for _, blank := range []string{"", "   "} {
		if _, err := db.ExecContext(ctx,
			`UPDATE execution_jobs SET worker_id = $1 WHERE id = $2`,
			blank, jobID,
		); err == nil {
			t.Fatalf("expected chk_exec_jobs_worker_id_nonempty to reject %q", blank)
		}
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE execution_jobs SET worker_id = 'pw-runner-01', last_heartbeat_at = NOW() WHERE id = $1`,
		jobID,
	); err != nil {
		t.Fatalf("update valid worker_id and last_heartbeat_at: %v", err)
	}

	// 5. Validate failure_classification enum values and reject invalid values.
	for _, fc := range []string{
		"infra_startup_failure",
		"scope_violation",
		"timeout",
		"assertion_failure",
		"target_unreachable",
		"cancelled",
		"worker_crash",
	} {
		if _, err := db.ExecContext(ctx,
			`UPDATE execution_jobs SET failure_classification = $1 WHERE id = $2`,
			fc, jobID,
		); err != nil {
			t.Fatalf("update valid failure_classification %q: %v", fc, err)
		}
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE execution_jobs SET failure_classification = 'unknown_reason' WHERE id = $1`,
		jobID,
	); err == nil {
		t.Fatal("expected chk_exec_jobs_failure_classification to reject 'unknown_reason'")
	}

	// 6. Test clean rollback through 00011 (-> 10) and re-application (-> latest).
	if err := database.RunMigrationDownTo(ctx, dsn, 10); err != nil {
		t.Fatalf("goose down-to 10 failed: %v", err)
	}
	for _, col := range []string{"frozen_test_cases", "worker_id", "last_heartbeat_at", "failure_classification"} {
		assertColumnExists(ctx, t, db, "execution_jobs", col, false)
	}
	assertIndexExists(ctx, t, db, "idx_exec_jobs_active_heartbeat", false)
	assertTableExists(ctx, t, db, "execution_jobs", true)

	if err := database.RunMigration(ctx, dsn, database.CommandUp); err != nil {
		t.Fatalf("goose up 00011 re-apply failed: %v", err)
	}
	for _, col := range []string{"frozen_test_cases", "worker_id", "last_heartbeat_at", "failure_classification"} {
		assertColumnExists(ctx, t, db, "execution_jobs", col, true)
	}
	assertIndexExists(ctx, t, db, "idx_exec_jobs_active_heartbeat", true)
}
