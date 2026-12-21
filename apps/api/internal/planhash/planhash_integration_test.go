package planhash_test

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
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

var safePlanHashDBIdent = regexp.MustCompile(`^sentriq_it_ph_[0-9a-f]{12}$`)

func resolveTestDSN() string {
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
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimPrefix(line, "SENTRIQ_DB_DSN=")
			return strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return ""
}

func setupIsolatedPlanHashDB(t *testing.T) *sql.DB {
	t.Helper()
	baseDSN := resolveTestDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or .env")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect admin DB: %v", err)
	}

	rnd := make([]byte, 6)
	if _, err := rand.Read(rnd); err != nil {
		_ = adminDB.Close()
		t.Fatalf("rand.Read: %v", err)
	}
	dbName := "sentriq_it_ph_" + hex.EncodeToString(rnd)
	if !safePlanHashDBIdent.MatchString(dbName) {
		_ = adminDB.Close()
		t.Fatalf("invalid db name %q", dbName)
	}

	// #nosec G202 -- validated against ^sentriq_it_ph_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create db: %v", err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("parse dsn: %v", err)
	}
	parsed.Path = "/" + dbName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- validated dbName.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("run migrations: %v", err)
	}

	db, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- validated dbName.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open temp db: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- validated dbName.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
	})
	return db
}

func TestPlanHashCompatibilityWithPostgresJSONBAndMigration00009(t *testing.T) {
	db := setupIsolatedPlanHashDB(t)
	ctx := context.Background()

	var userID, projID, targetID, planID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, password_hash, role, is_owner)
		 VALUES ('ph-owner@sentriq.local', 'PlanHash Owner', 'argon2id-test', 'qa_engineer', TRUE)
		 RETURNING id::text`,
	).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'PlanHash Integration') RETURNING id::text`, userID,
	).Scan(&projID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
		 VALUES ($1, 'web_url', 'Staging Web', 'https://staging.example.test', 'declared_authorized')
		 RETURNING id::text`, projID,
	).Scan(&targetID); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	planID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

	snap := planhash.PlanSnapshot{
		ProjectID: projID,
		Target: planhash.TargetSnapshot{
			ID:                  targetID,
			TargetType:          "web_url",
			CanonicalURL:        "https://staging.example.test",
			IsPrivateLab:        false,
			AuthorizationStatus: "declared_authorized",
			HasAuthConfig:       false,
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:        []string{"staging.example.test"},
			IncludePaths:        []string{"/*"},
			ExcludePaths:        []string{"/logout"},
			AllowedMethods:      []string{"GET", "POST"},
			AllowActiveScan:     false,
			MaxRequestsPerSec:   10,
			MaxCrawlDepth:       3,
			RepoMaxSizeMB:       100,
			RepoMaxExtractedMB:  250,
			RepoMaxFileCount:    15000,
			RepoMaxSingleFileKB: 2048,
			RepoExcludeGlobs:    []string{"node_modules/**"},
			PrivacyLevel:        "standard",
			AllowAutoRegister:   false,
			ConsentPolicy:       "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:       planID,
			Version:  1,
			Module:   "automation",
			ScanMode: "functional",
			Tools:    []string{"playwright"},
			Parameters: map[string]any{
				"zeta_flag":       true,
				"alpha_timeout":   600,
				"unicode_section": "Keamanan €",
			},
		},
	}

	built, err := planhash.BuildPlanHash(snap, nil)
	if err != nil {
		t.Fatalf("BuildPlanHash: %v", err)
	}

	// Persist plan_hash on test_plans and plan_snapshot (JSONB) + plan_hash on approvals.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO test_plans (id, project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1::uuid, $2::uuid, $3::uuid, 'Canonical Plan', 'automation', 'functional', '["playwright"]'::jsonb, $4::jsonb, $5, 'ready', $6::uuid)`,
		planID, projID, targetID, `{"zeta_flag":true,"alpha_timeout":600}`, built.PlanHash, userID,
	); err != nil {
		t.Fatalf("insert test_plans: %v", err)
	}

	var approvalID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		 ) VALUES ($1::uuid, $2::uuid, 1, $3, $4::jsonb, 'Approved', $5::uuid, $5::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
		 RETURNING id::text`,
		projID, planID, built.PlanHash, string(built.CanonicalSnapshot), userID,
	).Scan(&approvalID); err != nil {
		t.Fatalf("insert approvals: %v", err)
	}

	// Read plan_snapshot back out of PostgreSQL JSONB (PostgreSQL reorders object keys & spaces!).
	var pgSnapshotRaw []byte
	var storedHash string
	if err := db.QueryRowContext(ctx,
		`SELECT plan_snapshot::text, plan_hash FROM approvals WHERE id = $1::uuid`, approvalID,
	).Scan(&pgSnapshotRaw, &storedHash); err != nil {
		t.Fatalf("read back approvals snapshot: %v", err)
	}

	recomputedFromPG, err := planhash.HashJSON(pgSnapshotRaw)
	if err != nil {
		t.Fatalf("HashJSON(pgSnapshotRaw): %v", err)
	}
	if recomputedFromPG != storedHash || recomputedFromPG != built.PlanHash {
		t.Fatalf("PostgreSQL JSONB round-trip hash mismatch:\n stored=%s\n pgRecomputed=%s\n pgRaw=%s",
			storedHash, recomputedFromPG, string(pgSnapshotRaw))
	}

	// Insert execution_jobs using recomputedFromPG as verified_plan_hash -> trg_exec_jobs_approval_gate MUST accept it.
	var jobID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', $5::uuid)
		 RETURNING id::text`,
		projID, planID, approvalID, recomputedFromPG, userID,
	).Scan(&jobID); err != nil {
		t.Fatalf("insert execution_jobs with recomputed canonical hash failed: %v", err)
	}
	if jobID == "" {
		t.Fatal("expected non-empty execution_job id")
	}
}
