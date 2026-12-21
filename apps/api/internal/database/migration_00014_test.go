package database_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sentriq/sentriq/apps/api/internal/database"
)

func assertPGCode(t *testing.T, err error, wantCode, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected PostgreSQL error %s, got nil", label, wantCode)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("%s: expected *pgconn.PgError (%s), got %T: %v", label, wantCode, err, err)
	}
	if pgErr.Code != wantCode {
		t.Fatalf("%s: got SQLSTATE %s (%s), want %s", label, pgErr.Code, pgErr.Message, wantCode)
	}
}

type mig014Fixtures struct {
	userID   string
	projA    string
	projB    string
	targetA1 string
	targetA2 string
	targetB1 string
	planA1   string
	appA1    string
	jobA1    string
	jobA2    string
	resA1    string
	evA1     string
}

func seedMig014Fixtures(ctx context.Context, t *testing.T, db *sql.DB) mig014Fixtures {
	t.Helper()
	var f mig014Fixtures
	f.userID = insertSeedQAUser(ctx, t, db, "mig014@sentriq.local", "Mig 014 User")

	mustQuery := func(dest *string, q string, args ...any) {
		t.Helper()
		if err := db.QueryRowContext(ctx, q, args...).Scan(dest); err != nil {
			t.Fatalf("seed query failed (%s): %v", q, err)
		}
	}

	mustQuery(&f.projA, `INSERT INTO projects (created_by, name) VALUES ($1, 'Mig014 Project A') RETURNING id::text`, f.userID)
	mustQuery(&f.projB, `INSERT INTO projects (created_by, name) VALUES ($1, 'Mig014 Project B') RETURNING id::text`, f.userID)
	mustQuery(&f.targetA1, `INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status) VALUES ($1, 'T-A1', 'web_url', 'https://a1.example.com', 'declared_authorized') RETURNING id::text`, f.projA)
	mustQuery(&f.targetA2, `INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status) VALUES ($1, 'T-A2', 'web_url', 'https://a2.example.com', 'declared_authorized') RETURNING id::text`, f.projA)
	mustQuery(&f.targetB1, `INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status) VALUES ($1, 'T-B1', 'web_url', 'https://b1.example.com', 'declared_authorized') RETURNING id::text`, f.projB)

	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	mustQuery(&f.planA1, `INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, created_by) VALUES ($1, $2, 'Exp Plan A1', 'exploration', 'exploration', $3, $4) RETURNING id::text`, f.projA, f.targetA1, hashA, f.userID)
	mustQuery(&f.appA1, `INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + interval '24 hours') RETURNING id::text`, f.projA, f.planA1, hashA, f.userID)

	planA2 := ""
	mustQuery(&planA2, `INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, created_by) VALUES ($1, $2, 'Exp Plan A2', 'exploration', 'exploration', $3, $4) RETURNING id::text`, f.projA, f.targetA1, hashB, f.userID)
	appA2 := ""
	mustQuery(&appA2, `INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + interval '24 hours') RETURNING id::text`, f.projA, planA2, hashB, f.userID)

	mustQuery(&f.jobA1, `INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by) VALUES ($1, $2, $3, $4, 'exploration', 'playwright', 'Queued', $5) RETURNING id::text`, f.projA, f.planA1, f.appA1, hashA, f.userID)
	mustQuery(&f.jobA2, `INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by) VALUES ($1, $2, $3, $4, 'exploration', 'playwright', 'Queued', $5) RETURNING id::text`, f.projA, planA2, appA2, hashB, f.userID)

	mustQuery(&f.resA1, `INSERT INTO execution_results (project_id, execution_job_id, outcome) VALUES ($1, $2, 'Passed') RETURNING id::text`, f.projA, f.jobA1)
	evPath := "blobs/" + f.projA + "/" + hashA[:2] + "/" + hashA
	mustQuery(&f.evA1, `INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest) VALUES ($1, $2, 'exploration_log', 'inventory.jsonl', $3, 'application/x-ndjson', 100, $4) RETURNING id::text`, f.projA, f.resA1, evPath, hashA)
	return f
}

func TestMigration00014ElementInventoryConstraintsAndIntegrity(t *testing.T) {
	dsn, db := setupIsolatedMigrationDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Verify tables, columns, indexes, and triggers exist after goose up.
	for _, tbl := range []string{
		"discovered_pages",
		"interactive_elements",
		"test_case_element_links",
		"pending_blob_reservations",
		"exploration_inventory_receipts",
	} {
		assertTableExists(ctx, t, db, tbl, true)
	}
	assertColumnExists(ctx, t, db, "project_targets", "next_inventory_generation", true)
	assertColumnExists(ctx, t, db, "project_targets", "last_accepted_inventory_generation", true)
	assertColumnExists(ctx, t, db, "explorations", "inventory_generation", true)
	assertColumnExists(ctx, t, db, "explorations", "is_partial", true)
	assertIndexExists(ctx, t, db, "idx_ie_accounting", true)
	assertIndexExists(ctx, t, db, "idx_blob_res_active", true)
	assertIndexExists(ctx, t, db, "uq_inv_rcpt_target_gen", true)

	f := seedMig014Fixtures(ctx, t, db)

	// 2. execution_results.outcome must NOT accept 'Blocked' in 00014.
	_, err := db.ExecContext(ctx, `INSERT INTO execution_results (project_id, execution_job_id, outcome) VALUES ($1, $2, 'Blocked')`, f.projA, f.jobA2)
	assertPGCode(t, err, "23514", "execution_results.outcome=Blocked must remain rejected")

	// 3. Monotonic generation auto-allocation & uniqueness.
	var expA1ID, expA2ID string
	var gen1, gen2 int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO explorations (project_id, target_id, execution_job_id, created_by)
		 VALUES ($1, $2, $3, $4) RETURNING id::text, inventory_generation`,
		f.projA, f.targetA1, f.jobA1, f.userID,
	).Scan(&expA1ID, &gen1); err != nil {
		t.Fatalf("insert expA1: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO explorations (project_id, target_id, execution_job_id, created_by)
		 VALUES ($1, $2, $3, $4) RETURNING id::text, inventory_generation`,
		f.projA, f.targetA1, f.jobA2, f.userID,
	).Scan(&expA2ID, &gen2); err != nil {
		t.Fatalf("insert expA2: %v", err)
	}
	if gen1 != 1 || gen2 != 2 {
		t.Fatalf("expected monotonic generations (1, 2), got (%d, %d)", gen1, gen2)
	}

	// Duplicate generation on same target rejected (23505).
	planA3, appA3, jobA3 := "", "", ""
	hashC := strings.Repeat("c", 64)
	_ = db.QueryRowContext(ctx, `INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, created_by) VALUES ($1, $2, 'P3', 'exploration', 'exploration', $3, $4) RETURNING id::text`, f.projA, f.targetA1, hashC, f.userID).Scan(&planA3)
	_ = db.QueryRowContext(ctx, `INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + interval '24 hours') RETURNING id::text`, f.projA, planA3, hashC, f.userID).Scan(&appA3)
	_ = db.QueryRowContext(ctx, `INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by) VALUES ($1, $2, $3, $4, 'exploration', 'playwright', 'Queued', $5) RETURNING id::text`, f.projA, planA3, appA3, hashC, f.userID).Scan(&jobA3)
	_, err = db.ExecContext(ctx,
		`INSERT INTO explorations (project_id, target_id, execution_job_id, inventory_generation, created_by) VALUES ($1, $2, $3, 1, $4)`,
		f.projA, f.targetA1, jobA3, f.userID,
	)
	assertPGCode(t, err, "23505", "duplicate inventory_generation on same target")

	// 4. inspection_status has NO default 'COMPLETED' (omitted -> 23502; invalid -> 23514).
	stateHash := strings.Repeat("1", 64)
	_, err = db.ExecContext(ctx,
		`INSERT INTO discovered_pages (project_id, target_id, first_exploration_id, last_exploration_id, canonical_url, state_hash, scope_status)
		 VALUES ($1, $2, $3, $3, 'https://a1.example.com/', $4, 'IN_SCOPE')`,
		f.projA, f.targetA1, expA1ID, stateHash,
	)
	assertPGCode(t, err, "23502", "discovered_pages.inspection_status must have no default")

	_, err = db.ExecContext(ctx,
		`INSERT INTO discovered_pages (project_id, target_id, first_exploration_id, last_exploration_id, canonical_url, state_hash, inspection_status, scope_status)
		 VALUES ($1, $2, $3, $3, 'https://a1.example.com/', $4, 'UNKNOWN', 'IN_SCOPE')`,
		f.projA, f.targetA1, expA1ID, stateHash,
	)
	assertPGCode(t, err, "23514", "discovered_pages.inspection_status invalid enum")

	var pageA1ID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO discovered_pages (project_id, target_id, first_exploration_id, last_exploration_id, canonical_url, state_hash, inspection_status, scope_status, screenshot_evidence_id)
		 VALUES ($1, $2, $3, $3, 'https://a1.example.com/', $4, 'COMPLETED', 'IN_SCOPE', $5) RETURNING id::text`,
		f.projA, f.targetA1, expA1ID, stateHash, f.evA1,
	).Scan(&pageA1ID); err != nil {
		t.Fatalf("insert valid discovered_page: %v", err)
	}

	// 5. Whitespace & CHECK constraint truth table on interactive_elements.
	uid := strings.Repeat("2", 64)
	badCases := []struct {
		name      string
		scope     string
		oosCode   any
		oosReason any
		disp      string
		dCode     any
		dDetail   any
	}{
		{"oos_null_code", "OUT_OF_SCOPE", nil, "ext", "PENDING", nil, nil},
		{"oos_null_reason", "OUT_OF_SCOPE", "HOST_NOT_ALLOWED", nil, "PENDING", nil, nil},
		{"oos_empty_reason", "OUT_OF_SCOPE", "HOST_NOT_ALLOWED", "", "PENDING", nil, nil},
		{"oos_ws_all", "OUT_OF_SCOPE", "HOST_NOT_ALLOWED", " \t\n\r\f\v ", "PENDING", nil, nil},
		{"in_scope_with_reason", "IN_SCOPE", "HOST_NOT_ALLOWED", "ext", "PENDING", nil, nil},
		{"disp_tested_forbidden", "IN_SCOPE", nil, nil, "TESTED", nil, nil},
		{"disp_discovered_forbidden", "IN_SCOPE", nil, nil, "DISCOVERED", nil, nil},
		{"disp_scope_excluded_forbidden", "IN_SCOPE", nil, nil, "SKIPPED_WITH_REASON", "SCOPE_EXCLUDED", "excl"},
		{"disp_blocked_null_code", "IN_SCOPE", nil, nil, "BLOCKED", nil, "captcha"},
		{"disp_blocked_null_detail", "IN_SCOPE", nil, nil, "BLOCKED", "CAPTCHA_BARRIER", nil},
		{"disp_blocked_ws_detail", "IN_SCOPE", nil, nil, "BLOCKED", "CAPTCHA_BARRIER", "\t\n\r\f\v"},
		{"disp_wrong_category", "IN_SCOPE", nil, nil, "INACCESSIBLE", "ELEMENT_DISABLED", "disabled"},
	}
	for _, tc := range badCases {
		_, err = db.ExecContext(ctx,
			`INSERT INTO interactive_elements (
				project_id, target_id, page_id, element_uid, element_type, locator_strategy,
				anchor_source, identity_confidence, scope_status, out_of_scope_reason_code, out_of_scope_reason,
				disposition_status, disposition_reason_code, disposition_reason_detail
			) VALUES ($1, $2, $3, $4, 'button', 'role=button', 'test_id', 'STABLE', $5, $6, $7, $8, $9, $10)`,
			f.projA, f.targetA1, pageA1ID, uid, tc.scope, tc.oosCode, tc.oosReason, tc.disp, tc.dCode, tc.dDetail,
		)
		assertPGCode(t, err, "23514", "bad case "+tc.name)
	}

	// Valid Edge Case classification in test_cases.
	var tc1ID, tc2ID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_cases (project_id, target_id, test_case_code, classification, title, source_type, review_status, expected_result, created_by)
		 VALUES ($1, $2, 'TC-EDGE-1', 'Edge Case', 'Edge 1', 'manual', 'approved', 'ok', $3) RETURNING id::text`,
		f.projA, f.targetA1, f.userID,
	).Scan(&tc1ID); err != nil {
		t.Fatalf("insert Edge Case test_case: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_cases (project_id, target_id, test_case_code, classification, title, source_type, review_status, expected_result, created_by)
		 VALUES ($1, $2, 'TC-POS-1', 'Positive', 'Pos 1', 'manual', 'approved', 'ok', $3) RETURNING id::text`,
		f.projA, f.targetA1, f.userID,
	).Scan(&tc2ID); err != nil {
		t.Fatalf("insert Positive test_case: %v", err)
	}

	// 6. Cross-target & cross-project receipt rejection (23503).
	rawDig := strings.Repeat("d", 64)
	redDig := strings.Repeat("e", 64)
	_, err = db.ExecContext(ctx,
		`INSERT INTO exploration_inventory_receipts (project_id, target_id, exploration_id, inventory_generation, worker_raw_digest, server_stored_redacted_digest, evidence_id)
		 VALUES ($1, $2, $3, 1, $4, $5, $6)`,
		f.projA, f.targetA2, expA1ID, rawDig, redDig, f.evA1, // expA1 belongs to targetA1, NOT targetA2!
	)
	assertPGCode(t, err, "23503", "cross-target receipt must fail composite FK")

	_, err = db.ExecContext(ctx,
		`INSERT INTO exploration_inventory_receipts (project_id, target_id, exploration_id, inventory_generation, worker_raw_digest, server_stored_redacted_digest, evidence_id)
		 VALUES ($1, $2, $3, 1, $4, $5, $6)`,
		f.projB, f.targetB1, expA1ID, rawDig, redDig, f.evA1, // cross-project!
	)
	assertPGCode(t, err, "23503", "cross-project receipt must fail composite FK")

	// Valid receipt & duplicate generation rejection (23505).
	if _, err := db.ExecContext(ctx,
		`INSERT INTO exploration_inventory_receipts (project_id, target_id, exploration_id, inventory_generation, worker_raw_digest, server_stored_redacted_digest, evidence_id)
		 VALUES ($1, $2, $3, 1, $4, $5, $6)`,
		f.projA, f.targetA1, expA1ID, rawDig, redDig, f.evA1,
	); err != nil {
		t.Fatalf("insert valid receipt: %v", err)
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO exploration_inventory_receipts (project_id, target_id, exploration_id, inventory_generation, worker_raw_digest, server_stored_redacted_digest, evidence_id)
		 VALUES ($1, $2, $3, 1, $4, $5, $6)`,
		f.projA, f.targetA1, expA2ID, rawDig, redDig, f.evA1,
	)
	assertPGCode(t, err, "23505", "duplicate receipt for same (project, target, generation)")

	// 7. pending_blob_reservations uniqueness & status check.
	sp := "blobs/" + f.projA + "/" + redDig[:2] + "/" + redDig
	ik := strings.Repeat("f", 64)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO pending_blob_reservations (project_id, execution_job_id, attempt_number, storage_path, sha256_digest, idempotency_key, status, lease_expires_at)
		 VALUES ($1, $2, 1, $3, $4, $5, 'RESERVED', NOW() + interval '5 minutes')`,
		f.projA, f.jobA1, sp, redDig, ik,
	); err != nil {
		t.Fatalf("insert valid blob reservation: %v", err)
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO pending_blob_reservations (project_id, execution_job_id, attempt_number, storage_path, sha256_digest, idempotency_key, status, lease_expires_at)
		 VALUES ($1, $2, 1, $3, $4, $5, 'COMMITTED', NOW() + interval '5 minutes')`,
		f.projA, f.jobA1, sp, redDig, strings.Repeat("0", 64), // committed_at missing -> 23514
	)
	assertPGCode(t, err, "23514", "COMMITTED reservation without committed_at")

	// 8. Deferred N:M invariant trigger & two-connection concurrency tests.
	var el1ID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO interactive_elements (project_id, target_id, page_id, first_exploration_id, last_exploration_id, element_uid, element_type, locator_strategy, anchor_source, identity_confidence, scope_status, disposition_status)
		 VALUES ($1, $2, $3, $4, $4, $5, 'button', 'data-testid=save', 'test_id', 'STABLE', 'IN_SCOPE', 'PENDING') RETURNING id::text`,
		f.projA, f.targetA1, pageA1ID, expA1ID, uid,
	).Scan(&el1ID); err != nil {
		t.Fatalf("insert valid interactive_element: %v", err)
	}

	// Direct SQL bypass: HAS_TEST_CASE without link fails at COMMIT with 23514.
	txBad1, _ := db.BeginTx(ctx, nil)
	_, _ = txBad1.ExecContext(ctx, `UPDATE interactive_elements SET disposition_status = 'HAS_TEST_CASE' WHERE id = $1`, el1ID)
	assertPGCode(t, txBad1.Commit(), "23514", "HAS_TEST_CASE without link must fail at COMMIT")

	// Direct SQL bypass: PENDING with link fails at COMMIT with 23514.
	txBad2, _ := db.BeginTx(ctx, nil)
	_, _ = txBad2.ExecContext(ctx, `INSERT INTO test_case_element_links (project_id, test_case_id, interactive_element_id, created_by) VALUES ($1, $2, $3, $4)`, f.projA, tc1ID, el1ID, f.userID)
	assertPGCode(t, txBad2.Commit(), "23514", "PENDING with link must fail at COMMIT")

	// Valid two-connection concurrent link insertion on the same element (global lock order: test_cases -> interactive_elements).
	c1, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("open c1: %v", err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("open c2: %v", err)
	}
	defer func() { _ = c2.Close() }()

	t1, _ := c1.BeginTx(ctx, nil)
	if _, err := t1.ExecContext(ctx, `SELECT id FROM interactive_elements WHERE id = $1 AND project_id = $2 FOR UPDATE`, el1ID, f.projA); err != nil {
		t.Fatalf("t1 lock el1: %v", err)
	}
	if _, err := t1.ExecContext(ctx, `INSERT INTO test_case_element_links (project_id, test_case_id, interactive_element_id, created_by) VALUES ($1, $2, $3, $4)`, f.projA, tc1ID, el1ID, f.userID); err != nil {
		t.Fatalf("t1 insert link tc1: %v", err)
	}
	if _, err := t1.ExecContext(ctx, `UPDATE interactive_elements SET disposition_status = 'HAS_TEST_CASE' WHERE id = $1`, el1ID); err != nil {
		t.Fatalf("t1 update disp: %v", err)
	}

	c2Done := make(chan error, 1)
	go func() {
		t2, bErr := c2.BeginTx(ctx, nil)
		if bErr != nil {
			c2Done <- bErr
			return
		}
		if _, lErr := t2.ExecContext(ctx, `SELECT id FROM interactive_elements WHERE id = $1 AND project_id = $2 FOR UPDATE`, el1ID, f.projA); lErr != nil {
			_ = t2.Rollback()
			c2Done <- lErr
			return
		}
		if _, iErr := t2.ExecContext(ctx, `INSERT INTO test_case_element_links (project_id, test_case_id, interactive_element_id, created_by) VALUES ($1, $2, $3, $4)`, f.projA, tc2ID, el1ID, f.userID); iErr != nil {
			_ = t2.Rollback()
			c2Done <- iErr
			return
		}
		c2Done <- t2.Commit()
	}()
	time.Sleep(40 * time.Millisecond)
	if err := t1.Commit(); err != nil {
		t.Fatalf("t1 commit: %v", err)
	}
	if err := <-c2Done; err != nil {
		t.Fatalf("c2 concurrent link commit failed: %v", err)
	}

	// Deleting tc1 while tc2 remains linked keeps element HAS_TEST_CASE.
	if _, err := db.ExecContext(ctx, `DELETE FROM test_cases WHERE id = $1 AND project_id = $2`, tc1ID, f.projA); err != nil {
		t.Fatalf("delete tc1: %v", err)
	}
	var dispAfterTC1 string
	_ = db.QueryRowContext(ctx, `SELECT disposition_status FROM interactive_elements WHERE id = $1`, el1ID).Scan(&dispAfterTC1)
	if dispAfterTC1 != "HAS_TEST_CASE" {
		t.Fatalf("expected HAS_TEST_CASE while tc2 remains linked, got %s", dispAfterTC1)
	}

	// DeleteTestCaseTx pattern on last remaining link (tc2) resets element cleanly to PENDING.
	txDel, _ := db.BeginTx(ctx, nil)
	_, _ = txDel.ExecContext(ctx, `SELECT id FROM interactive_elements WHERE id = $1 AND project_id = $2 FOR UPDATE`, el1ID, f.projA)
	_, _ = txDel.ExecContext(ctx, `DELETE FROM test_cases WHERE id = $1 AND project_id = $2`, tc2ID, f.projA)
	_, _ = txDel.ExecContext(ctx, `UPDATE interactive_elements SET disposition_status = 'PENDING' WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM test_case_element_links WHERE interactive_element_id = $1)`, el1ID)
	if err := txDel.Commit(); err != nil {
		t.Fatalf("DeleteTestCaseTx commit: %v", err)
	}
	var dispAfterTC2 string
	_ = db.QueryRowContext(ctx, `SELECT disposition_status FROM interactive_elements WHERE id = $1`, el1ID).Scan(&dispAfterTC2)
	if dispAfterTC2 != "PENDING" {
		t.Fatalf("expected PENDING after last test_case deleted, got %s", dispAfterTC2)
	}

	// Column-specific ON DELETE SET NULL: deleting exploration nulls FK column but keeps project_id intact.
	var pageProjBefore string
	_ = db.QueryRowContext(ctx, `SELECT project_id::text FROM discovered_pages WHERE id = $1`, pageA1ID).Scan(&pageProjBefore)
	if _, err := db.ExecContext(ctx, `DELETE FROM exploration_inventory_receipts WHERE exploration_id = $1`, expA1ID); err != nil {
		t.Fatalf("delete receipt before exploration delete test: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM explorations WHERE id = $1`, expA1ID); err != nil {
		t.Fatalf("delete exploration: %v", err)
	}
	var gotProj string
	var gotFirstExp *string
	if err := db.QueryRowContext(ctx, `SELECT project_id::text, first_exploration_id::text FROM discovered_pages WHERE id = $1`, pageA1ID).Scan(&gotProj, &gotFirstExp); err != nil {
		t.Fatalf("query discovered_page after exploration delete: %v", err)
	}
	if gotProj != pageProjBefore || gotFirstExp != nil {
		t.Fatalf("expected project_id=%s and first_exploration_id=NULL, got proj=%s exp=%v", pageProjBefore, gotProj, gotFirstExp)
	}

	// ON DELETE CASCADE from discovered_pages succeeds cleanly without false deferred trigger errors
	// (deleting project_targets directly is intentionally blocked by 00009 fk_exec_jobs_plan_same_project_module when jobs exist).
	if _, err := db.ExecContext(ctx, `DELETE FROM discovered_pages WHERE id = $1`, pageA1ID); err != nil {
		t.Fatalf("cascade delete discovered_pages: %v", err)
	}

	// 9. Verify goose down-to 13 and re-up to 14 on disposable test DB ONLY.
	if err := database.RunMigrationDownTo(ctx, dsn, 13); err != nil {
		t.Fatalf("goose down-to 13 failed: %v", err)
	}
	assertTableExists(ctx, t, db, "interactive_elements", false)
	assertTableExists(ctx, t, db, "discovered_pages", false)
	assertTableExists(ctx, t, db, "reports", true)

	if err := database.RunMigration(ctx, dsn, database.CommandUp); err != nil {
		t.Fatalf("goose re-up 00014 failed: %v", err)
	}
	assertTableExists(ctx, t, db, "interactive_elements", true)
	assertTableExists(ctx, t, db, "pending_blob_reservations", true)
	assertTableExists(ctx, t, db, "exploration_inventory_receipts", true)
}
