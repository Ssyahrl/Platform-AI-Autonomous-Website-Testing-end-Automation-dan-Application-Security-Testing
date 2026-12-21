package database_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/database"
)

var safeMigrationTestDBIdent = regexp.MustCompile(`^sentriq_it_mig_[0-9a-f]{12}$`)

func resolveMigrationTestBaseDSN() string {
	for _, key := range []string{"SENTRIQ_TEST_DB_DSN", "SENTRIQ_DB_DSN"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}

	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimPrefix(line, "SENTRIQ_DB_DSN=")
			return strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return ""
}

func setupIsolatedMigrationDB(t *testing.T) (string, *sql.DB) {
	t.Helper()

	baseDSN := resolveMigrationTestBaseDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect PostgreSQL admin DB: %v", err)
	}

	randBytes := make([]byte, 6)
	if _, err := rand.Read(randBytes); err != nil {
		_ = adminDB.Close()
		t.Fatalf("rand.Read: %v", err)
	}
	dbName := "sentriq_it_mig_" + hex.EncodeToString(randBytes)
	if !safeMigrationTestDBIdent.MatchString(dbName) {
		_ = adminDB.Close()
		t.Fatalf("invalid temp db name %q", dbName)
	}

	// #nosec G202 -- dbName is strictly validated against ^sentriq_it_mig_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create isolated test DB %s: %v", dbName, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("parse base DSN: %v", err)
	}
	parsed.Path = "/" + dbName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- dbName is strictly validated against ^sentriq_it_mig_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("initial goose up failed: %v", err)
	}

	testDB, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- dbName is strictly validated against ^sentriq_it_mig_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open test DB pool: %v", err)
	}

	t.Cleanup(func() {
		_ = testDB.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- dbName is strictly validated against ^sentriq_it_mig_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	return tempDSN, testDB
}

func assertTableExists(ctx context.Context, t *testing.T, db *sql.DB, table string, want bool) {
	t.Helper()
	var exists bool
	err := db.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'public' AND table_name = $1
		)`,
		table,
	).Scan(&exists)
	if err != nil {
		t.Fatalf("check table %s existence: %v", table, err)
	}
	if exists != want {
		t.Fatalf("table %s existence mismatch: want=%v, got=%v", table, want, exists)
	}
}

func insertSeedQAUser(ctx context.Context, t *testing.T, db *sql.DB, email, name string) string {
	t.Helper()
	var userID string
	err := db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, password_hash, role, account_status, is_active)
		 VALUES ($1, $2, 'argon2id-test-placeholder', 'qa_engineer', 'active', TRUE)
		 RETURNING id::text`,
		email, name,
	).Scan(&userID)
	if err != nil {
		t.Fatalf("insert test user %s: %v", email, err)
	}
	return userID
}

func TestMigration00006UpDownUpAndRegression00001To00005(t *testing.T) {
	tempDSN, db := setupIsolatedMigrationDB(t)
	ctx := context.Background()

	expectedTables := []string{
		"projects",
		"project_targets",
		"target_scopes",
		"test_email_providers",
		"target_accounts",
	}

	// 1. Successful migration up creates all 5 Phase 3 tables while keeping 00001-00005 tables intact.
	for _, tbl := range expectedTables {
		assertTableExists(ctx, t, db, tbl, true)
	}
	assertTableExists(ctx, t, db, "users", true)
	assertTableExists(ctx, t, db, "audit_logs", true)

	// Insert baseline user & audit_logs row to prove 00001-00005 state & triggers survive 00006 down/up.
	ownerID := insertSeedQAUser(ctx, t, db, "mig-owner@sentriq.local", "Migration Owner")
	var auditID int64
	err := db.QueryRowContext(ctx,
		`INSERT INTO audit_logs (actor_id, event_type, entity_type, entity_id, metadata, entry_hash)
		 VALUES ($1, 'system.migration_check', 'users', $2, '{}'::jsonb, repeat('a', 64))
		 RETURNING id`,
		ownerID, ownerID,
	).Scan(&auditID)
	if err != nil {
		t.Fatalf("insert baseline audit_log: %v", err)
	}

	// 2. Migration rollback (down to version 5) drops the Phase 3 tables cleanly without affecting 00001-00005.
	if err := database.RunMigrationDownTo(ctx, tempDSN, 5); err != nil {
		t.Fatalf("goose down-to 5 failed: %v", err)
	}
	for _, tbl := range expectedTables {
		assertTableExists(ctx, t, db, tbl, false)
	}
	assertTableExists(ctx, t, db, "users", true)
	assertTableExists(ctx, t, db, "audit_logs", true)

	// 3. Re-application (up 00006) succeeds cleanly with zero leftover duplicate objects.
	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		t.Fatalf("goose re-up 00006 failed: %v", err)
	}
	for _, tbl := range expectedTables {
		assertTableExists(ctx, t, db, tbl, true)
	}

	// Verify audit_logs append-only trigger and row survived down/up.
	if _, err := db.ExecContext(ctx, `UPDATE audit_logs SET event_type = 'tampered' WHERE id = $1`, auditID); err == nil {
		t.Fatal("expected audit_logs append-only trigger to reject UPDATE after migration cycle")
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE id = $1`, auditID).Scan(&count); err != nil {
		t.Fatalf("query survived audit_logs: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected survived audit_log count=1, got %d", count)
	}
}

func TestMigration00006ConstraintsOwnershipCrossProjectAndCascades(t *testing.T) {
	_, db := setupIsolatedMigrationDB(t)
	ctx := context.Background()

	userA := insertSeedQAUser(ctx, t, db, "qa-a@sentriq.local", "QA Engineer A")
	userB := insertSeedQAUser(ctx, t, db, "qa-b@sentriq.local", "QA Engineer B")

	// Create Project A (User A) and Project B (User B) — same project name allowed for DIFFERENT users!
	var projA, projB string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name, description) VALUES ($1, 'Checkout App', 'Project A') RETURNING id::text`,
		userA,
	).Scan(&projA); err != nil {
		t.Fatalf("insert projA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name, description) VALUES ($1, 'Checkout App', 'Project B') RETURNING id::text`,
		userB,
	).Scan(&projB); err != nil {
		t.Fatalf("insert projB with same name for different owner: %v", err)
	}

	// Unique constraint: duplicate (created_by, name) rejected for same owner.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Checkout App')`,
		userA,
	); err == nil {
		t.Fatal("expected unique violation for duplicate (created_by, name)")
	}

	// Archive consistency: status='archived' requires non-null archived_at.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO projects (created_by, name, status) VALUES ($1, 'Bad Archive', 'archived')`,
		userA,
	); err == nil {
		t.Fatal("expected check violation for archived project with null archived_at")
	}

	// Ownership FK: deleting owning QA Engineer must be rejected (ON DELETE RESTRICT).
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, userA); err == nil {
		t.Fatal("expected ON DELETE RESTRICT to block deleting userA while owning projects")
	}

	// Foreign key integrity: nonexistent user/project rejected.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ('99999999-9999-9999-9999-999999999999', 'Ghost')`,
	); err == nil {
		t.Fatal("expected FK violation for nonexistent project owner")
	}

	// Insert valid targets in Project A and Project B (one private lab, one GitHub repo).
	nonce12 := []byte("123456789012")
	cipherBytes := []byte("encrypted-secret-blob")

	var targetA, targetB string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets
		 (project_id, target_type, name, web_url, authorization_status, is_private_lab, private_lab_endpoints, auth_config_encrypted, auth_config_nonce)
		 VALUES ($1, 'web_url', 'Lab Dummy', 'http://dummy-shop.lab:3000', 'declared_authorized', TRUE,
		         '[{"host":"dummy-shop.lab","ip":"172.29.0.10","port":3000}]'::jsonb, $2, $3)
		 RETURNING id::text`,
		projA, cipherBytes, nonce12,
	).Scan(&targetA); err != nil {
		t.Fatalf("insert valid private lab targetA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, target_type, name, repo_url, default_branch, authorization_status)
		 VALUES ($1, 'github_repo', 'Shop Repo', 'https://github.com/org/shop', 'main', 'declared_authorized')
		 RETURNING id::text`,
		projB,
	).Scan(&targetB); err != nil {
		t.Fatalf("insert valid github_repo targetB: %v", err)
	}

	// Invalid project_targets checks:
	invalidTargetQueries := []struct {
		name string
		sql  string
	}{
		{
			"web_url_with_repo_url",
			`INSERT INTO project_targets (project_id, target_type, name, web_url, repo_url) VALUES ($1, 'web_url', 'Bad', 'https://a.test', 'https://github.com/a/b')`,
		},
		{
			"private_lab_missing_endpoints",
			`INSERT INTO project_targets (project_id, target_type, name, web_url, is_private_lab, private_lab_endpoints) VALUES ($1, 'web_url', 'BadLab', 'http://lab:3000', TRUE, '[]'::jsonb)`,
		},
		{
			"bad_gcm_nonce_length",
			`INSERT INTO project_targets (project_id, target_type, name, web_url, auth_config_encrypted, auth_config_nonce) VALUES ($1, 'web_url', 'BadNonce', 'https://a.test', '\x0102'::bytea, '\x0102'::bytea)`,
		},
	}
	for _, tc := range invalidTargetQueries {
		if _, err := db.ExecContext(ctx, tc.sql, projA); err == nil {
			t.Fatalf("expected check failure for %s", tc.name)
		}
	}

	// Insert valid target_scope for targetA + verify 1-to-1 unique constraint & invalid bounds rejection.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO target_scopes (target_id, allowed_hosts, allow_active_scan, allow_auto_register, consent_policy, updated_by)
		 VALUES ($1, '["dummy-shop.lab"]'::jsonb, FALSE, TRUE, 'explicit_required_only', $2)`,
		targetA, userA,
	); err != nil {
		t.Fatalf("insert valid target_scope: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO target_scopes (target_id, updated_by) VALUES ($1, $2)`,
		targetA, userA,
	); err == nil {
		t.Fatal("expected unique violation on duplicate target_scopes.target_id")
	}

	invalidScopeQueries := []struct {
		name string
		sql  string
	}{
		{"rps_zero", `INSERT INTO target_scopes (target_id, max_requests_per_sec, updated_by) VALUES ($1, 0, $2)`},
		{"rps_over_100", `INSERT INTO target_scopes (target_id, max_requests_per_sec, updated_by) VALUES ($1, 101, $2)`},
		{"depth_over_10", `INSERT INTO target_scopes (target_id, max_crawl_depth, updated_by) VALUES ($1, 11, $2)`},
		{"repo_size_over_100", `INSERT INTO target_scopes (target_id, repo_max_size_mb, updated_by) VALUES ($1, 101, $2)`},
		{"repo_extracted_over_250", `INSERT INTO target_scopes (target_id, repo_max_extracted_mb, updated_by) VALUES ($1, 251, $2)`},
		{"repo_files_over_15000", `INSERT INTO target_scopes (target_id, repo_max_file_count, updated_by) VALUES ($1, 15001, $2)`},
		{"repo_single_file_over_2048", `INSERT INTO target_scopes (target_id, repo_max_single_file_kb, updated_by) VALUES ($1, 2049, $2)`},
		{"bad_privacy_level", `INSERT INTO target_scopes (target_id, privacy_level, updated_by) VALUES ($1, 'public', $2)`},
		{"bad_consent_policy", `INSERT INTO target_scopes (target_id, consent_policy, updated_by) VALUES ($1, 'accept_everything_silently', $2)`},
	}
	for _, tc := range invalidScopeQueries {
		if _, err := db.ExecContext(ctx, tc.sql, targetB, userB); err == nil {
			t.Fatalf("expected scope check rejection for %s", tc.name)
		}
	}

	// Create email providers in Project A and Project B.
	var provA, provB string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_email_providers (project_id, name, provider_kind, endpoint_url, credentials_encrypted, credentials_nonce, created_by)
		 VALUES ($1, 'Lab Mailpit', 'mailpit', 'http://mailpit.lab:8025', $2, $3, $4) RETURNING id::text`,
		projA, cipherBytes, nonce12, userA,
	).Scan(&provA); err != nil {
		t.Fatalf("insert provA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_email_providers (project_id, name, provider_kind, endpoint_url, created_by)
		 VALUES ($1, 'Lab Mailhog B', 'mailhog', 'http://mailhog.lab:8025', $2) RETURNING id::text`,
		projB, userB,
	).Scan(&provB); err != nil {
		t.Fatalf("insert provB: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_email_providers (project_id, name, provider_kind, endpoint_url, created_by)
		 VALUES ($1, 'Public Gmail', 'gmail', 'https://gmail.com', $2)`,
		projA, userA,
	); err == nil {
		t.Fatal("expected check violation for unauthorized provider_kind")
	}

	// Cross-project relationship rejection:
	// 1. Account claiming project_id=projA linked to target_id=targetB (belongs to projB) MUST FAIL.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO target_accounts (project_id, target_id, account_label, email, password_encrypted, password_nonce, account_origin, created_by)
		 VALUES ($1, $2, 'cross-target', 'u@lab.test', $3, $4, 'manual', $5)`,
		projA, targetB, cipherBytes, nonce12, userA,
	); err == nil {
		t.Fatal("expected composite FK to reject cross-project target_id")
	}

	// 2. Account in projA referencing email_provider_id=provB (belongs to projB) MUST FAIL.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO target_accounts (project_id, target_id, email_provider_id, account_label, email, password_encrypted, password_nonce, account_origin, created_by)
		 VALUES ($1, $2, $3, 'cross-prov', 'u@lab.test', $4, $5, 'auto_registered', $6)`,
		projA, targetA, provB, cipherBytes, nonce12, userA,
	); err == nil {
		t.Fatal("expected composite FK to reject cross-project email_provider_id")
	}

	// Valid same-project target account insertion:
	var accA string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO target_accounts (project_id, target_id, email_provider_id, account_label, email, password_encrypted, password_nonce, account_origin, registration_status, created_by)
		 VALUES ($1, $2, $3, 'buyer_01', 'buyer01@mailpit.lab', $4, $5, 'auto_registered', 'login_verified', $6)
		 RETURNING id::text`,
		projA, targetA, provA, cipherBytes, nonce12, userA,
	).Scan(&accA); err != nil {
		t.Fatalf("insert valid same-project target_account: %v", err)
	}

	// Deleting test_email_providers provA sets ONLY email_provider_id = NULL (preserving project_id & row!).
	if _, err := db.ExecContext(ctx, `DELETE FROM test_email_providers WHERE id = $1`, provA); err != nil {
		t.Fatalf("delete test_email_providers provA: %v", err)
	}
	var retainedProjID string
	var clearedProvID sql.NullString
	if err := db.QueryRowContext(ctx,
		`SELECT project_id::text, email_provider_id::text FROM target_accounts WHERE id = $1`, accA,
	).Scan(&retainedProjID, &clearedProvID); err != nil {
		t.Fatalf("query target_account after provider deletion: %v", err)
	}
	if retainedProjID != projA || clearedProvID.Valid {
		t.Fatalf("expected project_id=%s and email_provider_id=NULL, got proj=%s prov=%+v", projA, retainedProjID, clearedProvID)
	}

	// Deleting project projA cascades cleanly to project_targets, target_scopes, and target_accounts.
	if _, err := db.ExecContext(ctx, `DELETE FROM projects WHERE id = $1`, projA); err != nil {
		t.Fatalf("delete projA cascade: %v", err)
	}
	for _, q := range []struct {
		tbl string
		sql string
	}{
		{"project_targets", `SELECT COUNT(*) FROM project_targets WHERE project_id = $1`},
		{"target_scopes", `SELECT COUNT(*) FROM target_scopes WHERE target_id = $1`},
		{"target_accounts", `SELECT COUNT(*) FROM target_accounts WHERE project_id = $1`},
	} {
		var arg = projA
		if q.tbl == "target_scopes" {
			arg = targetA
		}
		var cnt int
		if err := db.QueryRowContext(ctx, q.sql, arg).Scan(&cnt); err != nil {
			t.Fatalf("count %s after cascade: %v", q.tbl, err)
		}
		if cnt != 0 {
			t.Fatalf("expected 0 remaining rows in %s after project delete cascade, got %d", q.tbl, cnt)
		}
	}
}

func TestMigration00007TestEmailProvidersStatusLifecycle(t *testing.T) {
	tempDSN, db := setupIsolatedMigrationDB(t)
	ctx := context.Background()

	userID := insertSeedQAUser(ctx, t, db, "m7-owner@sentriq.local", "Migration 7 Owner")
	var projID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'M7 Project') RETURNING id::text`, userID).Scan(&projID); err != nil {
		t.Fatalf("insert project: %v", err)
	}

	// Private lab email provider without endpoints must be rejected by chk_test_email_providers_private_lab.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_email_providers (project_id, name, provider_kind, endpoint_url, is_private_lab, private_lab_endpoints, created_by)
		 VALUES ($1, 'Bad Lab Mailpit', 'mailpit', 'http://mailpit.lab:8025', TRUE, '[]'::jsonb, $2)`,
		projID, userID,
	); err == nil {
		t.Fatal("expected check constraint rejection for is_private_lab=true with empty private_lab_endpoints")
	}

	// Masked credential without encrypted credential must be rejected.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_email_providers (project_id, name, provider_kind, endpoint_url, credentials_masked, created_by)
		 VALUES ($1, 'Bad Mask', 'sandbox_webhook', 'https://webhook.example.test', '****1234', $2)`,
		projID, userID,
	); err == nil {
		t.Fatal("expected check constraint rejection for credentials_masked without credentials_encrypted")
	}

	// Valid row with status columns succeeds.
	var provID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_email_providers (project_id, name, provider_kind, endpoint_url, is_private_lab, private_lab_endpoints, connection_status, last_latency_ms, created_by)
		 VALUES ($1, 'Lab Mailpit', 'mailpit', 'http://mailpit.lab:8025', TRUE, '[{"host":"mailpit.lab","ip":"172.29.0.20","port":8025}]'::jsonb, 'connected', 12, $2)
		 RETURNING id::text`,
		projID, userID,
	).Scan(&provID); err != nil {
		t.Fatalf("insert valid 00007 test_email_provider: %v", err)
	}
	if provID == "" {
		t.Fatal("expected non-empty provider ID")
	}

	// Roll back to version 6 and re-apply 00007+ cleanly.
	if err := database.RunMigrationDownTo(ctx, tempDSN, 6); err != nil {
		t.Fatalf("down-to 6 failed: %v", err)
	}
	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		t.Fatalf("re-up 00007+ failed: %v", err)
	}
}

func TestMigration00008AIConfigsOwnerAndTriggerLifecycle(t *testing.T) {
	tempDSN, db := setupIsolatedMigrationDB(t)
	ctx := context.Background()

	ownerID := insertSeedQAUser(ctx, t, db, "m8-owner@sentriq.local", "Migration 8 Owner")
	invitedID := insertSeedQAUser(ctx, t, db, "m8-invited@sentriq.local", "Migration 8 Invited")

	if _, err := db.ExecContext(ctx, `UPDATE users SET is_owner = TRUE WHERE id = $1`, ownerID); err != nil {
		t.Fatalf("mark owner user: %v", err)
	}

	// Single-owner partial unique index must reject a second owner.
	if _, err := db.ExecContext(ctx, `UPDATE users SET is_owner = TRUE WHERE id = $1`, invitedID); err == nil {
		t.Fatal("expected uq_users_single_owner rejection for second is_owner=true user")
	}

	// Owner can create both Cloud and Local AI configurations.
	var ownerLocalID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO ai_model_configs (owner_user_id, name, provider_type, adapter_kind, base_url, model_id, is_default)
		 VALUES ($1, 'Owner Ollama', 'local', 'ollama', 'http://127.0.0.1:11434', 'qwen2.5-coder:3b', TRUE)
		 RETURNING id::text`,
		ownerID,
	).Scan(&ownerLocalID); err != nil {
		t.Fatalf("insert owner local AI config: %v", err)
	}

	// Second default for the same owner must be rejected by uq_ai_model_configs_owner_default.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO ai_model_configs (owner_user_id, name, provider_type, adapter_kind, base_url, model_id, is_default)
		 VALUES ($1, 'Owner Second Default', 'local', 'ollama', 'http://127.0.0.1:11434', 'qwen3:4b', TRUE)`,
		ownerID,
	); err == nil {
		t.Fatal("expected uq_ai_model_configs_owner_default rejection for second default config on same user")
	}

	// Invited QA Engineer MUST be rejected by trg_ai_model_configs_local_owner_only when inserting Local AI.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO ai_model_configs (owner_user_id, name, provider_type, adapter_kind, base_url, model_id)
		 VALUES ($1, 'Invited Illegal Local', 'local', 'ollama', 'http://127.0.0.1:11434', 'qwen2.5-coder:3b')`,
		invitedID,
	); err == nil {
		t.Fatal("expected trg_ai_model_configs_local_owner_only rejection for non-owner local AI config")
	}

	// Invited QA Engineer CAN create their own Cloud AI config (even using the same profile name as another user, and their own is_default=TRUE).
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	var invitedCloudID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO ai_model_configs (
			owner_user_id, name, provider_type, adapter_kind, base_url, model_id,
			api_key_encrypted, api_key_nonce, api_key_masked, is_default
		 ) VALUES ($1, 'Owner Ollama', 'cloud', 'openai', 'https://api.openai.com/v1', 'gpt-4o-mini', $2, $3, '****7890', TRUE)
		 RETURNING id::text`,
		invitedID, []byte("ciphertext-bytes-123456"), nonce,
	).Scan(&invitedCloudID); err != nil {
		t.Fatalf("insert invited cloud AI config: %v", err)
	}

	// Key triplet constraint must reject incomplete encrypted key columns.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO ai_model_configs (
			owner_user_id, name, provider_type, adapter_kind, base_url, model_id, api_key_masked
		 ) VALUES ($1, 'Broken Key Triplet', 'cloud', 'openai', 'https://api.openai.com/v1', 'gpt-4o-mini', '****0000')`,
		invitedID,
	); err == nil {
		t.Fatal("expected chk_ai_model_configs_key_triplet rejection")
	}

	// Cross-user ai_sessions binding to another user's model_config_id must be rejected by fk_ai_sessions_model_same_owner.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO ai_sessions (user_id, model_config_id, session_purpose, title)
		 VALUES ($1, $2, 'assistant_chat', 'Cross User Illegal Session')`,
		invitedID, ownerLocalID,
	); err == nil {
		t.Fatal("expected fk_ai_sessions_model_same_owner rejection for cross-user model_config_id")
	}

	// Same-user ai_session succeeds, and deleting the config sets model_config_id NULL while keeping user_id intact.
	var sessionID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO ai_sessions (user_id, model_config_id, session_purpose, title)
		 VALUES ($1, $2, 'assistant_chat', 'Invited Cloud Session')
		 RETURNING id::text`,
		invitedID, invitedCloudID,
	).Scan(&sessionID); err != nil {
		t.Fatalf("insert valid ai_session: %v", err)
	}

	if _, err := db.ExecContext(ctx, `DELETE FROM ai_model_configs WHERE id = $1`, invitedCloudID); err != nil {
		t.Fatalf("delete ai_model_config referenced by session: %v", err)
	}
	var nullModelID sql.NullString
	var keptUserID string
	if err := db.QueryRowContext(ctx,
		`SELECT model_config_id::text, user_id::text FROM ai_sessions WHERE id = $1`, sessionID,
	).Scan(&nullModelID, &keptUserID); err != nil {
		t.Fatalf("query ai_session after config deletion: %v", err)
	}
	if nullModelID.Valid || keptUserID != invitedID {
		t.Fatalf("expected model_config_id=NULL and user_id=%s, got model_config_id=%+v user_id=%s", invitedID, nullModelID, keptUserID)
	}

	// Roll back to version 7 and re-apply 00008+ cleanly.
	if err := database.RunMigrationDownTo(ctx, tempDSN, 7); err != nil {
		t.Fatalf("down-to 7 failed: %v", err)
	}
	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		t.Fatalf("re-up 00008+ failed: %v", err)
	}
}

func TestMigration00009And00010LifecycleUpDownUp(t *testing.T) {
	tempDSN, db := setupIsolatedMigrationDB(t)
	ctx := context.Background()

	expectedNewTables := []string{
		"test_plans",
		"approvals",
		"execution_jobs",
		"browser_sessions",
		"execution_results",
		"evidence",
		"explorations",
		"exploration_observations",
		"features",
		"test_cases",
		"test_case_executions",
		"execution_step_results",
	}

	for _, tbl := range expectedNewTables {
		assertTableExists(ctx, t, db, tbl, true)
	}

	// Verify deferred FK on target_accounts.created_by_execution_id exists.
	var fkExists bool
	if err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM information_schema.table_constraints
			WHERE table_schema = 'public'
			  AND table_name = 'target_accounts'
			  AND constraint_name = 'fk_target_accounts_execution_job'
			  AND constraint_type = 'FOREIGN KEY'
		)`).Scan(&fkExists); err != nil {
		t.Fatalf("check fk_target_accounts_execution_job: %v", err)
	}
	if !fkExists {
		t.Fatal("expected fk_target_accounts_execution_job foreign key on target_accounts")
	}

	// Roll back cleanly to version 8 (00010 then 00009).
	if err := database.RunMigrationDownTo(ctx, tempDSN, 8); err != nil {
		t.Fatalf("goose down-to 8 failed: %v", err)
	}
	for _, tbl := range expectedNewTables {
		assertTableExists(ctx, t, db, tbl, false)
	}
	// Earlier tables remain intact.
	for _, oldTbl := range []string{"users", "audit_logs", "projects", "project_targets", "target_accounts", "ai_model_configs"} {
		assertTableExists(ctx, t, db, oldTbl, true)
	}

	// Re-apply cleanly.
	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		t.Fatalf("goose re-up 00009-00010 failed: %v", err)
	}
	for _, tbl := range expectedNewTables {
		assertTableExists(ctx, t, db, tbl, true)
	}
}

func TestMigration00009And00010ConstraintsApprovalsExecutionAndCases(t *testing.T) {
	_, db := setupIsolatedMigrationDB(t)
	ctx := context.Background()

	userA := insertSeedQAUser(ctx, t, db, "e4-a@sentriq.local", "E4 QA A")
	userB := insertSeedQAUser(ctx, t, db, "e4-b@sentriq.local", "E4 QA B")

	var projA, projB, targetA, targetB string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'E4 Proj A') RETURNING id::text`, userA,
	).Scan(&projA); err != nil {
		t.Fatalf("insert projA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'E4 Proj B') RETURNING id::text`, userB,
	).Scan(&projB); err != nil {
		t.Fatalf("insert projB: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
		 VALUES ($1, 'web_url', 'Target A', 'https://app-a.example.test', 'declared_authorized') RETURNING id::text`,
		projA,
	).Scan(&targetA); err != nil {
		t.Fatalf("insert targetA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
		 VALUES ($1, 'web_url', 'Target B', 'https://app-b.example.test', 'declared_authorized') RETURNING id::text`,
		projB,
	).Scan(&targetB); err != nil {
		t.Fatalf("insert targetB: %v", err)
	}

	planHash := strings.Repeat("b", 64)
	otherHash := strings.Repeat("c", 64)
	shaHex := strings.Repeat("d", 64)

	// 1. test_plans rejects cross-project target_id and invalid module/scan_mode combination.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, plan_hash, created_by)
		 VALUES ($1, $2, 'Cross Project Target Plan', 'automation', 'functional', '["playwright"]'::jsonb, $3, $4)`,
		projA, targetB, planHash, userA,
	); err == nil {
		t.Fatal("expected fk_test_plans_target_same_project rejection for cross-project target")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, plan_hash, created_by)
		 VALUES ($1, $2, 'Mismatch Mode', 'automation', 'active', '["playwright"]'::jsonb, $3, $4)`,
		projA, targetA, planHash, userA,
	); err == nil {
		t.Fatal("expected chk_test_plans_module_scan_mode rejection")
	}

	var expPlanA, autoPlanA, autoPlanA2, planB string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, plan_hash, status, created_by)
		 VALUES ($1, $2, 'Explore Plan A', 'exploration', 'exploration', '["playwright"]'::jsonb, $3, 'ready', $4) RETURNING id::text`,
		projA, targetA, planHash, userA,
	).Scan(&expPlanA); err != nil {
		t.Fatalf("insert expPlanA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, plan_hash, status, created_by)
		 VALUES ($1, $2, 'Auto Plan A', 'automation', 'functional', '["playwright"]'::jsonb, $3, 'ready', $4) RETURNING id::text`,
		projA, targetA, planHash, userA,
	).Scan(&autoPlanA); err != nil {
		t.Fatalf("insert autoPlanA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, plan_hash, status, created_by)
		 VALUES ($1, $2, 'Auto Plan A2', 'automation', 'functional', '["playwright"]'::jsonb, $3, 'ready', $4) RETURNING id::text`,
		projA, targetA, planHash, userA,
	).Scan(&autoPlanA2); err != nil {
		t.Fatalf("insert autoPlanA2: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, plan_hash, status, created_by)
		 VALUES ($1, $2, 'Auto Plan B', 'automation', 'functional', '["playwright"]'::jsonb, $3, 'ready', $4) RETURNING id::text`,
		projB, targetB, planHash, userB,
	).Scan(&planB); err != nil {
		t.Fatalf("insert planB: %v", err)
	}

	// 2. approvals lifecycle checks & cross-project rejection.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by)
		 VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Pending Approval', $4)`,
		projA, planB, planHash, userA,
	); err == nil {
		t.Fatal("expected fk_approvals_plan_same_project rejection for cross-project plan")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by)
		 VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4)`,
		projA, expPlanA, planHash, userA,
	); err == nil {
		t.Fatal("expected chk_approvals_approved_fields rejection for Approved without decided_by/expires_at")
	}

	var pendingApprovalID, expiredApprovalID, approvedExpID, approvedAutoID, approvedAutoID2 string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by)
		 VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Pending Approval', $4) RETURNING id::text`,
		projA, expPlanA, planHash, userA,
	).Scan(&pendingApprovalID); err != nil {
		t.Fatalf("insert pending approval: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at
		 ) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW() - INTERVAL '25 hours', NOW() - INTERVAL '1 hour')
		 RETURNING id::text`,
		projA, expPlanA, planHash, userA,
	).Scan(&expiredApprovalID); err != nil {
		t.Fatalf("insert past-expires_at approval: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		 ) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + INTERVAL '24 hours', 1)
		 RETURNING id::text`,
		projA, expPlanA, planHash, userA,
	).Scan(&approvedExpID); err != nil {
		t.Fatalf("insert approved exploration approval: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		 ) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + INTERVAL '24 hours', 1)
		 RETURNING id::text`,
		projA, autoPlanA, planHash, userA,
	).Scan(&approvedAutoID); err != nil {
		t.Fatalf("insert approved auto approval: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		 ) VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + INTERVAL '24 hours', 1)
		 RETURNING id::text`,
		projA, autoPlanA2, planHash, userA,
	).Scan(&approvedAutoID2); err != nil {
		t.Fatalf("insert approved auto approval 2: %v", err)
	}

	// 3. execution_jobs MUST NEVER bypass Approval Gate or plan_hash.
	for _, tc := range []struct {
		name string
		sql  string
		args []any
	}{
		{
			"pending_approval_blocked",
			`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
			 VALUES ($1, $2, $3, $4, 'exploration', 'playwright', $5)`,
			[]any{projA, expPlanA, pendingApprovalID, planHash, userA},
		},
		{
			"expired_approval_blocked",
			`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
			 VALUES ($1, $2, $3, $4, 'exploration', 'playwright', $5)`,
			[]any{projA, expPlanA, expiredApprovalID, planHash, userA},
		},
		{
			"plan_hash_mismatch_blocked",
			`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
			 VALUES ($1, $2, $3, $4, 'exploration', 'playwright', $5)`,
			[]any{projA, expPlanA, approvedExpID, otherHash, userA},
		},
		{
			"cross_plan_approval_rejected",
			`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
			 VALUES ($1, $2, $3, $4, 'automation', 'playwright', $5)`,
			[]any{projA, autoPlanA, approvedExpID, planHash, userA},
		},
		{
			"module_worker_mismatch_rejected",
			`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
			 VALUES ($1, $2, $3, $4, 'automation', 'zap', $5)`,
			[]any{projA, autoPlanA, approvedAutoID, planHash, userA},
		},
	} {
		if _, err := db.ExecContext(ctx, tc.sql, tc.args...); err == nil {
			t.Fatalf("expected execution_jobs rejection for %s", tc.name)
		}
	}

	// Valid primary execution job with idempotency_key succeeds.
	idemKey := "11111111-1111-4111-8111-111111111111"
	var expJobID, autoJobID, autoJobID2 string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (idempotency_key, project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1::uuid, $2, $3, $4, $5, 'exploration', 'playwright', $6) RETURNING id::text`,
		idemKey, projA, expPlanA, approvedExpID, planHash, userA,
	).Scan(&expJobID); err != nil {
		t.Fatalf("insert valid exploration execution_job: %v", err)
	}

	// Duplicate primary / idempotency dispatch on the same approval MUST fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO execution_jobs (idempotency_key, project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1::uuid, $2, $3, $4, $5, 'exploration', 'playwright', $6)`,
		idemKey, projA, expPlanA, approvedExpID, planHash, userA,
	); err == nil {
		t.Fatal("expected single-use & idempotency unique index rejection on duplicate dispatch")
	}

	// Zero-contact retry vs target-contacted retry tests:
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, target_contacted, triggered_by)
		 VALUES ($1, $2, $3, $4, 'automation', 'playwright', 'Failed', FALSE, $5) RETURNING id::text`,
		projA, autoPlanA, approvedAutoID, planHash, userA,
	).Scan(&autoJobID); err != nil {
		t.Fatalf("insert failed zero-contact autoJobID: %v", err)
	}
	var retryJobID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (parent_execution_id, attempt_number, project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1, 2, $2, $3, $4, $5, 'automation', 'playwright', $6) RETURNING id::text`,
		autoJobID, projA, autoPlanA, approvedAutoID, planHash, userA,
	).Scan(&retryJobID); err != nil {
		t.Fatalf("expected zero-contact retry (attempt 2) to succeed, got: %v", err)
	}
	// Second retry on same parent MUST fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO execution_jobs (parent_execution_id, attempt_number, project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1, 2, $2, $3, $4, $5, 'automation', 'playwright', $6)`,
		autoJobID, projA, autoPlanA, approvedAutoID, planHash, userA,
	); err == nil {
		t.Fatal("expected uq_exec_jobs_parent_retry rejection for third attempt")
	}

	// Target-contacted job CANNOT revert target_contacted and CANNOT be retried.
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, target_contacted, triggered_by)
		 VALUES ($1, $2, $3, $4, 'automation', 'playwright', 'Failed', TRUE, $5) RETURNING id::text`,
		projA, autoPlanA2, approvedAutoID2, planHash, userA,
	).Scan(&autoJobID2); err != nil {
		t.Fatalf("insert contacted failed autoJobID2: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE execution_jobs SET target_contacted = FALSE WHERE id = $1`, autoJobID2); err == nil {
		t.Fatal("expected trg_exec_jobs_target_contacted_monotonic rejection when flipping target_contacted TRUE -> FALSE")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO execution_jobs (parent_execution_id, attempt_number, project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1, 2, $2, $3, $4, $5, 'automation', 'playwright', $6)`,
		autoJobID2, projA, autoPlanA2, approvedAutoID2, planHash, userA,
	); err == nil {
		t.Fatal("expected retry rejection when parent target_contacted=TRUE")
	}

	// Direct deletion of referenced approval or test_plan MUST be rejected while execution_jobs exists.
	if _, err := db.ExecContext(ctx, `DELETE FROM approvals WHERE id = $1`, approvedExpID); err == nil {
		t.Fatal("expected FK violation blocking direct deletion of approval referenced by execution_jobs")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM test_plans WHERE id = $1`, expPlanA); err == nil {
		t.Fatal("expected FK violation blocking direct deletion of test_plan referenced by execution_jobs")
	}

	// 4. browser_sessions, execution_results, and evidence + path traversal checks.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO browser_sessions (execution_job_id, stream_status, frames_emitted)
		 VALUES ($1, 'streaming', 12)`,
		expJobID,
	); err != nil {
		t.Fatalf("insert browser_session: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO browser_sessions (execution_job_id, stream_status, closed_at)
		 VALUES ($1, 'closed', NULL)`,
		autoJobID,
	); err == nil {
		t.Fatal("expected chk_browser_sessions_closed rejection for closed session with NULL closed_at")
	}

	var execResID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_results (project_id, execution_job_id, outcome, duration_ms)
		 VALUES ($1, $2, 'Passed', 1540) RETURNING id::text`,
		projA, expJobID,
	).Scan(&execResID); err != nil {
		t.Fatalf("insert execution_results: %v", err)
	}

	// Path traversal in evidence file_name or storage_path MUST fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
		 VALUES ($1, $2, 'screenshot', '../pwn.png', 'proj/exec/screenshot/pwn.png', 'image/png', 100, $3)`,
		projA, execResID, shaHex,
	); err == nil {
		t.Fatal("expected evidence file_name path traversal rejection")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
		 VALUES ($1, $2, 'playwright_trace', 'trace.zip', '/etc/passwd', 'application/zip', 100, $3)`,
		projA, execResID, shaHex,
	); err == nil {
		t.Fatal("expected evidence absolute storage_path rejection")
	}

	var evidenceID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
		 VALUES ($1, $2, 'screenshot', 'login-step-1.png', 'projA/exp1/screenshot/login-step-1.png', 'image/png', 4096, $3)
		 RETURNING id::text`,
		projA, execResID, shaHex,
	).Scan(&evidenceID); err != nil {
		t.Fatalf("insert valid evidence: %v", err)
	}

	// 5. explorations -> exploration_observations -> features -> test_cases -> test_case_executions -> execution_step_results.
	var explorationID, obsID, featureID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO explorations (project_id, target_id, execution_job_id, status, pages_visited, forms_detected, created_by)
		 VALUES ($1, $2, $3, 'COMPLETED', 4, 2, $4) RETURNING id::text`,
		projA, targetA, expJobID, userA,
	).Scan(&explorationID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO exploration_observations (
			project_id, exploration_id, observation_type, observed_url, page_title,
			dom_selector_candidates, screenshot_evidence_id
		 ) VALUES ($1, $2, 'form', 'https://app-a.example.test/login', 'Login', '["[data-testid=email]"]'::jsonb, $3)
		 RETURNING id::text`,
		projA, explorationID, evidenceID,
	).Scan(&obsID); err != nil {
		t.Fatalf("insert exploration_observation: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO features (project_id, exploration_id, source_observation_id, name)
		 VALUES ($1, $2, $3, 'Authentication') RETURNING id::text`,
		projA, explorationID, obsID,
	).Scan(&featureID); err != nil {
		t.Fatalf("insert feature: %v", err)
	}

	// Observed test_case without observation_id MUST fail.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_cases (project_id, target_id, feature_id, test_case_code, classification, title, source_type, expected_result, created_by)
		 VALUES ($1, $2, $3, 'TC-BAD-1', 'Positive', '[Positive] Bad Observed', 'observed', 'Redirect dashboard', $4)`,
		projA, targetA, featureID, userA,
	); err == nil {
		t.Fatal("expected chk_test_cases_observed_provenance rejection when source_type=observed lacks observation_id")
	}

	// Unapproved test_case CANNOT be executed in test_case_executions.
	var unapprovedTCID, approvedTCID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_cases (project_id, target_id, feature_id, test_plan_id, test_case_code, classification, title, source_type, review_status, expected_result, created_by)
		 VALUES ($1, $2, $3, $4, 'TC-AI-001', 'Negative', '[Negative] AI Draft', 'ai_recommended', 'ai_suggested', 'Error displayed', $5)
		 RETURNING id::text`,
		projA, targetA, featureID, autoPlanA, userA,
	).Scan(&unapprovedTCID); err != nil {
		t.Fatalf("insert ai_suggested test_case: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, expected_result, triggered_by)
		 VALUES ($1, $2, $3, 'PASS', 'Error displayed', $4)`,
		projA, autoJobID, unapprovedTCID, userA,
	); err == nil {
		t.Fatal("expected trg_tc_exec_require_approved rejection for unapproved test_case")
	}

	// Approved observed test_case succeeds, supports immutable execution + step results + latest_execution_case_id!
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_cases (project_id, target_id, feature_id, test_plan_id, observation_id, test_case_code, classification, title, source_type, review_status, expected_result, created_by)
		 VALUES ($1, $2, $3, $4, $5, 'TC-AUTH-001', 'Positive', '[Positive] Valid Login', 'observed', 'approved', 'Redirect to dashboard', $6)
		 RETURNING id::text`,
		projA, targetA, featureID, autoPlanA, obsID, userA,
	).Scan(&approvedTCID); err != nil {
		t.Fatalf("insert approved observed test_case: %v", err)
	}

	var tcExecID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, duration_ms, triggered_by)
		 VALUES ($1, $2, $3, 'PASS', 'Navigated to /dashboard', 'Redirect to dashboard', 820, $4)
		 RETURNING id::text`,
		projA, retryJobID, approvedTCID, userA,
	).Scan(&tcExecID); err != nil {
		t.Fatalf("insert valid test_case_execution: %v", err)
	}

	if _, err := db.ExecContext(ctx,
		`UPDATE test_cases SET latest_execution_status = 'PASS', latest_execution_case_id = $1 WHERE id = $2`,
		tcExecID, approvedTCID,
	); err != nil {
		t.Fatalf("update test_cases.latest_execution_case_id: %v", err)
	}

	if _, err := db.ExecContext(ctx,
		`INSERT INTO execution_step_results (project_id, test_case_execution_id, step_index, action, target_locator, status, actual_output, screenshot_evidence_id, duration_ms)
		 VALUES ($1, $2, 1, 'goto', 'https://app-a.example.test/login', 'PASS', 'HTTP 200', $3, 310)`,
		projA, tcExecID, evidenceID,
	); err != nil {
		t.Fatalf("insert valid execution_step_result: %v", err)
	}

	// Cross-project step_result referencing projB evidence / projA tcExec MUST fail.
	var execResB, evB string
	var planBJobID, appBID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		 VALUES ($1, $2, 1, $3, '{}'::jsonb, 'Approved', $4, $4, NOW(), NOW() + INTERVAL '24 hours', 1) RETURNING id::text`,
		projB, planB, planHash, userB,
	).Scan(&appBID); err != nil {
		t.Fatalf("insert appBID: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1, $2, $3, $4, 'automation', 'playwright', $5) RETURNING id::text`,
		projB, planB, appBID, planHash, userB,
	).Scan(&planBJobID); err != nil {
		t.Fatalf("insert planBJobID: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_results (project_id, execution_job_id, outcome) VALUES ($1, $2, 'Passed') RETURNING id::text`,
		projB, planBJobID,
	).Scan(&execResB); err != nil {
		t.Fatalf("insert execResB: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
		 VALUES ($1, $2, 'screenshot', 'b.png', 'projB/b.png', 'image/png', 100, $3) RETURNING id::text`,
		projB, execResB, shaHex,
	).Scan(&evB); err != nil {
		t.Fatalf("insert evB: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO execution_step_results (project_id, test_case_execution_id, step_index, action, status, screenshot_evidence_id)
		 VALUES ($1, $2, 2, 'click', 'PASS', $3)`,
		projA, tcExecID, evB,
	); err == nil {
		t.Fatal("expected fk_exec_step_results_evidence_same_project rejection for cross-project evidence")
	}

	// Deleting evidence nulls screenshot_evidence_id cleanly while preserving project_id.
	if _, err := db.ExecContext(ctx, `DELETE FROM evidence WHERE id = $1`, evidenceID); err != nil {
		t.Fatalf("delete evidence: %v", err)
	}
	var nullEv sql.NullString
	var keptProj string
	if err := db.QueryRowContext(ctx,
		`SELECT project_id::text, screenshot_evidence_id::text FROM execution_step_results WHERE test_case_execution_id = $1 AND step_index = 1`,
		tcExecID,
	).Scan(&keptProj, &nullEv); err != nil {
		t.Fatalf("query step result after evidence delete: %v", err)
	}
	if keptProj != projA || nullEv.Valid {
		t.Fatalf("expected project_id=%s and screenshot_evidence_id=NULL, got proj=%s ev=%+v", projA, keptProj, nullEv)
	}

	// Deleting entire Project A MUST cascade cleanly across ALL 12 new tables without FK conflict!
	if _, err := db.ExecContext(ctx, `DELETE FROM projects WHERE id = $1`, projA); err != nil {
		t.Fatalf("delete project A full cascade: %v", err)
	}
	for _, tbl := range []string{
		"test_plans", "approvals", "execution_jobs", "execution_results",
		"explorations", "exploration_observations", "features", "test_cases",
		"test_case_executions", "execution_step_results",
	} {
		var cnt int
		// #nosec G202 -- tbl iterates strictly over constant table literals above.
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tbl+` WHERE project_id = $1`, projA).Scan(&cnt); err != nil {
			t.Fatalf("count remaining rows in %s: %v", tbl, err)
		}
		if cnt != 0 {
			t.Fatalf("expected 0 remaining rows in %s after project A cascade, got %d", tbl, cnt)
		}
	}
}
