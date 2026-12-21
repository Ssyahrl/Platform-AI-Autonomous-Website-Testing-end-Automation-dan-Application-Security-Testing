package database_test

import (
	"context"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/database"
)

func TestMigration00013ReportsTableConstraintsAndRollback(t *testing.T) {
	dsn, db := setupIsolatedMigrationDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Verify reports table, columns, and index exist after goose up.
	assertTableExists(ctx, t, db, "reports", true)
	for _, col := range []string{
		"id", "project_id", "title", "included_execution_ids",
		"summary_stats", "executive_summary", "report_body_markdown",
		"ai_session_id", "generated_by", "created_at",
	} {
		assertColumnExists(ctx, t, db, "reports", col, true)
	}
	assertIndexExists(ctx, t, db, "idx_reports_project_time", true)

	// 2. Seed user, project, and ai_session, then verify valid insert & CHECK constraints.
	userID := insertSeedQAUser(ctx, t, db, "mig013@sentriq.local", "Mig 013 User")
	var projID, sessionID, reportID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Mig013 Project') RETURNING id::text`,
		userID,
	).Scan(&projID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO ai_sessions (user_id, project_id, session_purpose, title)
		 VALUES ($1, $2, 'report_generation', 'Report Session') RETURNING id::text`,
		userID, projID,
	).Scan(&sessionID); err != nil {
		t.Fatalf("seed ai_session: %v", err)
	}

	if err := db.QueryRowContext(ctx,
		`INSERT INTO reports (project_id, title, included_execution_ids, summary_stats, executive_summary, report_body_markdown, ai_session_id, generated_by)
		 VALUES ($1, 'Baseline Report', '[]'::jsonb, '{"schema_version":"consolidated_report.v1"}'::jsonb, 'Exec summary', '# Report', $2, $3)
		 RETURNING id::text`,
		projID, sessionID, userID,
	).Scan(&reportID); err != nil {
		t.Fatalf("insert valid report: %v", err)
	}

	// Reject blank title.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO reports (project_id, title, report_body_markdown, generated_by)
		 VALUES ($1, '   ', '# Report', $2)`,
		projID, userID,
	); err == nil {
		t.Fatal("expected CHECK constraint to reject blank title")
	}

	// Reject non-array included_execution_ids and non-object summary_stats.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO reports (project_id, title, included_execution_ids, report_body_markdown, generated_by)
		 VALUES ($1, 'Bad JSON Array', '{}'::jsonb, '# Report', $2)`,
		projID, userID,
	); err == nil {
		t.Fatal("expected CHECK constraint to reject non-array included_execution_ids")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO reports (project_id, title, summary_stats, report_body_markdown, generated_by)
		 VALUES ($1, 'Bad JSON Object', '[]'::jsonb, '# Report', $2)`,
		projID, userID,
	); err == nil {
		t.Fatal("expected CHECK constraint to reject non-object summary_stats")
	}

	// Verify deleting ai_session sets ai_session_id = NULL rather than deleting report.
	if _, err := db.ExecContext(ctx, `DELETE FROM ai_sessions WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("delete ai_session: %v", err)
	}
	var gotSession *string
	if err := db.QueryRowContext(ctx, `SELECT ai_session_id::text FROM reports WHERE id = $1`, reportID).Scan(&gotSession); err != nil {
		t.Fatalf("query report after session delete: %v", err)
	}
	if gotSession != nil {
		t.Fatalf("expected ai_session_id NULL after ai_sessions delete, got %q", *gotSession)
	}

	// 3. Verify clean goose down (13 -> 12) and re-up (12 -> 13).
	if err := database.RunMigrationDownTo(ctx, dsn, 12); err != nil {
		t.Fatalf("goose down-to 12 failed: %v", err)
	}
	assertTableExists(ctx, t, db, "reports", false)
	assertIndexExists(ctx, t, db, "idx_reports_project_time", false)
	assertTableExists(ctx, t, db, "defects", true)

	if err := database.RunMigration(ctx, dsn, database.CommandUp); err != nil {
		t.Fatalf("goose re-up 00013 failed: %v", err)
	}
	assertTableExists(ctx, t, db, "reports", true)
	assertIndexExists(ctx, t, db, "idx_reports_project_time", true)
}
