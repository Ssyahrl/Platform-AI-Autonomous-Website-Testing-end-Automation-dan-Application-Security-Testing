package database_test

import (
	"context"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/database"
)

func TestMigration00012FindingsTablesConstraintsAndRollback(t *testing.T) {
	dsn, db := setupIsolatedMigrationDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Verify tables, key columns, and indexes exist after goose up.
	for _, tbl := range []string{"defects", "security_findings", "source_audit_findings"} {
		assertTableExists(ctx, t, db, tbl, true)
	}
	for _, col := range []string{
		"execution_result_id", "test_case_id", "test_case_execution_id",
		"source_type", "defect_type", "priority", "status", "triage_note",
	} {
		assertColumnExists(ctx, t, db, "defects", col, true)
	}
	for _, idx := range []string{
		"uq_defects_auto_tc_execution",
		"idx_defects_project_filters",
		"idx_defects_exec_result",
		"idx_defects_test_case",
		"idx_defects_tc_execution",
		"uq_sec_findings_result_fingerprint",
		"idx_sec_findings_project_filters",
		"idx_sec_findings_exec_result",
		"uq_src_audit_findings_result_fingerprint",
		"idx_src_audit_findings_project_filters",
		"idx_src_audit_findings_exec_result",
		"idx_src_audit_findings_target_file",
	} {
		assertIndexExists(ctx, t, db, idx, true)
	}

	// 2. Seed two isolated projects with execution_results, test_case, and test_case_execution.
	userID := insertSeedQAUser(ctx, t, db, "mig012@sentriq.local", "Mig 012 User")
	var projA, projB, targetA, targetRepoA, planA, appA, jobA, execResA, tcA, tcExecA string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Mig012 A') RETURNING id::text`, userID,
	).Scan(&projA); err != nil {
		t.Fatalf("seed project A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Mig012 B') RETURNING id::text`, userID,
	).Scan(&projB); err != nil {
		t.Fatalf("seed project B: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		 VALUES ($1, 'Target A', 'web_url', 'https://a.example.test', 'declared_authorized') RETURNING id::text`, projA,
	).Scan(&targetA); err != nil {
		t.Fatalf("seed web target A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, repo_url, default_branch, authorization_status)
		 VALUES ($1, 'Repo A', 'github_repo', 'https://github.com/org/repo', 'main', 'declared_authorized') RETURNING id::text`, projA,
	).Scan(&targetRepoA); err != nil {
		t.Fatalf("seed repo target A: %v", err)
	}

	planHash := "2222222222222222222222222222222222222222222222222222222222222222"
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, status, created_by)
		 VALUES ($1, $2, 'Plan A', 'automation', 'functional', $3, 'ready', $4) RETURNING id::text`,
		projA, targetA, planHash, userID,
	).Scan(&planA); err != nil {
		t.Fatalf("seed plan A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		 VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + INTERVAL '24 hours', 1) RETURNING id::text`,
		projA, planA, planHash, userID,
	).Scan(&appA); err != nil {
		t.Fatalf("seed approval A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by)
		 VALUES ($1, $2, $3, $4, 'automation', 'playwright', 'Completed', $5) RETURNING id::text`,
		projA, planA, appA, planHash, userID,
	).Scan(&jobA); err != nil {
		t.Fatalf("seed job A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
		 VALUES ($1, $2, 'Failed', '{}'::jsonb, 120) RETURNING id::text`,
		projA, jobA,
	).Scan(&execResA); err != nil {
		t.Fatalf("seed exec_result A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_cases (project_id, target_id, test_plan_id, test_case_code, classification, title, source_type, review_status, expected_result, is_enabled, created_by)
		 VALUES ($1, $2, $3, 'TC-012', 'Positive', 'Login fails on locked user', 'manual', 'approved', 'Shows error', TRUE, $4) RETURNING id::text`,
		projA, targetA, planA, userID,
	).Scan(&tcA); err != nil {
		t.Fatalf("seed test_case A: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, triggered_by)
		 VALUES ($1, $2, $3, 'FAIL', 'Returned 500', 'Shows error', $4) RETURNING id::text`,
		projA, jobA, tcA, userID,
	).Scan(&tcExecA); err != nil {
		t.Fatalf("seed test_case_execution A: %v", err)
	}

	// 3. Automated defect uniqueness + composite project isolation + manual defect support.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO defects (project_id, execution_result_id, test_case_id, test_case_execution_id, source_type, title, defect_type, priority)
		 VALUES ($1, $2, $3, $4, 'automated', 'Auto Login Failure', 'assertion', 'High')`,
		projA, execResA, tcA, tcExecA,
	); err != nil {
		t.Fatalf("insert automated defect: %v", err)
	}
	// Duplicate automated defect on same test_case_execution_id must fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO defects (project_id, execution_result_id, test_case_id, test_case_execution_id, source_type, title, defect_type, priority)
		 VALUES ($1, $2, $3, $4, 'automated', 'Duplicate Auto Defect', 'assertion', 'High')`,
		projA, execResA, tcA, tcExecA,
	); err == nil {
		t.Fatal("expected uq_defects_auto_tc_execution to reject duplicate automated defect")
	}
	// Manual defect referencing same project/execution/case is allowed, as is standalone manual defect.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO defects (project_id, source_type, title, defect_type, priority, created_by)
		 VALUES ($1, 'manual', 'Manual Standalone Defect', 'ui', 'Medium', $2)`,
		projA, userID,
	); err != nil {
		t.Fatalf("insert standalone manual defect: %v", err)
	}
	// Automated defect missing required references must fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO defects (project_id, source_type, title, defect_type)
		 VALUES ($1, 'automated', 'Missing Refs', 'assertion')`,
		projA,
	); err == nil {
		t.Fatal("expected chk_defects_automated_refs to fail when automated defect lacks refs")
	}
	// Cross-project FK on defects must fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO defects (project_id, execution_result_id, test_case_id, test_case_execution_id, source_type, title, defect_type)
		 VALUES ($1, $2, $3, $4, 'manual', 'Cross Project Defect', 'api')`,
		projB, execResA, tcA, tcExecA,
	); err == nil {
		t.Fatal("expected composite FK to reject cross-project defect")
	}

	// 4. Security findings constraints & cross-project isolation.
	fp := "3333333333333333333333333333333333333333333333333333333333333333"
	if _, err := db.ExecContext(ctx,
		`INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, severity, confidence, affected_url, fingerprint)
		 VALUES ($1, $2, 'zap', '10021', 'X-Content-Type-Options Missing', 'Low', 'High', 'https://a.example.test/', $3)`,
		projA, execResA, fp,
	); err != nil {
		t.Fatalf("insert security finding: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, severity, confidence, affected_url, fingerprint)
		 VALUES ($1, $2, 'zap', '10021', 'Duplicate FP', 'Low', 'High', 'https://a.example.test/', $3)`,
		projA, execResA, fp,
	); err == nil {
		t.Fatal("expected uq_sec_findings_result_fingerprint to reject duplicate fingerprint")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, severity, confidence, affected_url)
		 VALUES ($1, $2, 'nuclei', 'cve-test', 'Cross Project', 'High', 'Confirmed', 'https://a.example.test/')`,
		projB, execResA,
	); err == nil {
		t.Fatal("expected composite FK to reject cross-project security finding")
	}

	// 5. Source audit findings verdict-severity invariant, line range, and path traversal defense.
	sha := "abcdef0123456789abcdef0123456789abcdef01"
	if _, err := db.ExecContext(ctx,
		`INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, severity, title, file_path, line_start, line_end)
		 VALUES ($1, $2, $3, $4, 'semgrep', 'risky_pattern', 'confirmed', 'High', 'SQL Injection Risk', 'apps/api/handler.go', 10, 15)`,
		projA, execResA, targetRepoA, sha,
	); err != nil {
		t.Fatalf("insert source audit finding: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, severity, title, file_path)
		 VALUES ($1, $2, $3, $4, 'ai_reviewer', 'boundary_violation', 'needs_validation', 'Medium', 'Invalid Severity', 'apps/api/handler.go')`,
		projA, execResA, targetRepoA, sha,
	); err == nil {
		t.Fatal("expected chk_src_audit_verdict_severity to reject non-null severity on needs_validation")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, title, file_path)
		 VALUES ($1, $2, $3, $4, 'gitleaks', 'hardcoded_secret', 'needs_validation', 'Bad Path', '../secrets.env')`,
		projA, execResA, targetRepoA, sha,
	); err == nil {
		t.Fatal("expected file_path CHECK to reject traversal path")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, title, file_path, line_start, line_end)
		 VALUES ($1, $2, $3, $4, 'semgrep', 'risky_pattern', 'rejected', 'Bad Lines', 'a.go', 20, 10)`,
		projA, execResA, targetRepoA, sha,
	); err == nil {
		t.Fatal("expected chk_src_audit_line_range to reject line_end < line_start")
	}

	// 6. Verify clean goose down through 00012 (-> 11) and re-up (-> latest).
	if err := database.RunMigrationDownTo(ctx, dsn, 11); err != nil {
		t.Fatalf("goose down-to 11 failed: %v", err)
	}
	for _, tbl := range []string{"defects", "security_findings", "source_audit_findings"} {
		assertTableExists(ctx, t, db, tbl, false)
	}
	for _, tbl := range []string{"test_cases", "test_case_executions", "execution_results", "evidence"} {
		assertTableExists(ctx, t, db, tbl, true)
	}

	if err := database.RunMigration(ctx, dsn, database.CommandUp); err != nil {
		t.Fatalf("goose re-up 00012 failed: %v", err)
	}
	for _, tbl := range []string{"defects", "security_findings", "source_audit_findings"} {
		assertTableExists(ctx, t, db, tbl, true)
	}
}
