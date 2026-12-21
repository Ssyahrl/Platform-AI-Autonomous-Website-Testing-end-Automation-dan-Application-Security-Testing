package approval_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

var safeApprovalTestDBIdent = regexp.MustCompile(`^sentriq_it_apr_[0-9a-f]{12}$`)

func setupIsolatedApprovalDB(t *testing.T) *sql.DB {
	t.Helper()
	baseDSN := resolveApprovalTestBaseDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or .env SENTRIQ_DB_DSN")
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
	dbName := "sentriq_it_apr_" + hex.EncodeToString(rnd)
	if !safeApprovalTestDBIdent.MatchString(dbName) {
		_ = adminDB.Close()
		t.Fatalf("invalid db name %q", dbName)
	}

	// #nosec G202 -- validated against ^sentriq_it_apr_[0-9a-f]{12}$.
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
	db.SetMaxOpenConns(16)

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

func resolveApprovalTestBaseDSN() string {
	for _, key := range []string{"SENTRIQ_TEST_DB_DSN", "SENTRIQ_DB_DSN"} {
		if dsn := strings.TrimSpace(os.Getenv(key)); dsn != "" {
			return dsn
		}
	}
	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 8192)
	n, _ := f.Read(buf)
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			return strings.Trim(strings.TrimPrefix(line, "SENTRIQ_DB_DSN="), `"'`)
		}
	}
	return ""
}

func TestApprovalStateTransitionsSchemaConstraintsAndConcurrentConsume(t *testing.T) {
	db := setupIsolatedApprovalDB(t)
	ctx := context.Background()
	auditSvc, err := auditlog.New(db)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}

	var userID, projID, targetID, planID string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (email, full_name, password_hash, role, is_owner)
		VALUES ('apr-state@sentriq.local', 'Approval QA', 'argon2id', 'qa_engineer', TRUE)
		RETURNING id::text`,
	).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'Approval State Project') RETURNING id::text`,
		userID,
	).Scan(&projID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
		VALUES ($1::uuid, 'web_url', 'Staging', 'https://staging.example.test', 'declared_authorized')
		RETURNING id::text`,
		projID,
	).Scan(&targetID); err != nil {
		t.Fatalf("insert target: %v", err)
	}

	planID = "33333333-3333-4333-8333-333333333333"
	snapRes, err := planhash.BuildPlanHash(planhash.PlanSnapshot{
		ProjectID: projID,
		Target: planhash.TargetSnapshot{
			ID:                  targetID,
			TargetType:          "web_url",
			CanonicalURL:        "https://staging.example.test",
			AuthorizationStatus: "declared_authorized",
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:      []string{"staging.example.test"},
			IncludePaths:      []string{"/*"},
			AllowedMethods:    []string{"GET"},
			MaxRequestsPerSec: 10,
			MaxCrawlDepth:     3,
			PrivacyLevel:      "standard",
			ConsentPolicy:     "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:         planID,
			Version:    1,
			Module:     "automation",
			ScanMode:   "functional",
			Tools:      []string{"playwright"},
			Parameters: map[string]any{"timeout_seconds": 600},
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildPlanHash: %v", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO test_plans (id, project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'Approval Plan', 'automation', 'functional', '["playwright"]'::jsonb, '{}'::jsonb, $4, 'ready', $5::uuid)`,
		planID, projID, targetID, snapRes.PlanHash, userID,
	); err != nil {
		t.Fatalf("insert test_plan: %v", err)
	}

	// Create Pending Approval using domain constructor and insert into PostgreSQL (checks chk_approvals_pending_fields).
	now := time.Now().UTC()
	appID := "44444444-4444-4444-8444-444444444444"
	pendingRes, err := approval.NewPendingApproval(appID, projID, planID, 1, snapRes.PlanHash, snapRes.CanonicalSnapshot, userID, now)
	if err != nil {
		t.Fatalf("NewPendingApproval: %v", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO approvals (id, project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, max_executions, executions_used, requested_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6::jsonb, $7, $8::uuid, $9, $10, $11)`,
		pendingRes.Approval.ID, pendingRes.Approval.ProjectID, pendingRes.Approval.TestPlanID,
		pendingRes.Approval.PlanVersion, pendingRes.Approval.PlanHash, string(pendingRes.Approval.PlanSnapshot),
		pendingRes.Approval.Status, pendingRes.Approval.RequestedBy, pendingRes.Approval.MaxExecutions,
		pendingRes.Approval.ExecutionsUsed, pendingRes.Approval.RequestedAt,
	); err != nil {
		t.Fatalf("insert pending approval violates 00009 constraints: %v", err)
	}

	// Approve transition -> persist -> verify 00009 chk_approvals_approved_fields + trg_exec_jobs_approval_gate.
	appRes, err := approval.Approve(pendingRes.Approval, userID, snapRes.PlanHash, snapRes.PlanHash, "Verified", now)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		UPDATE approvals
		SET status = $2, decided_by = $3::uuid, decided_at = $4, expires_at = $5, decision_note = $6
		WHERE id = $1::uuid`,
		appRes.Approval.ID, appRes.Approval.Status, *appRes.Approval.DecidedBy,
		*appRes.Approval.DecidedAt, *appRes.Approval.ExpiresAt, appRes.Approval.DecisionNote,
	); err != nil {
		t.Fatalf("update to Approved violates 00009 constraints: %v", err)
	}

	// Concurrent single-use atomic consumption test: 10 goroutines race to consume the same approval.
	// Exactly 1 goroutine may acquire executions_used=1 and insert the primary attempt_number=1 execution_job!
	const workers = 10
	var successes atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			tx, txErr := db.BeginTx(ctx, nil)
			if txErr != nil {
				t.Errorf("BeginTx: %v", txErr)
				return
			}
			defer func() { _ = tx.Rollback() }()

			var gotHash string
			err := tx.QueryRowContext(ctx, `
				UPDATE approvals
				SET executions_used = executions_used + 1
				WHERE id = $1::uuid
				  AND status = 'Approved'
				  AND executions_used = 0
				  AND expires_at > NOW()
				RETURNING plan_hash`, appRes.Approval.ID).Scan(&gotHash)
			if err == sql.ErrNoRows {
				return
			}
			if err != nil {
				t.Errorf("atomic consume UPDATE failed: %v", err)
				return
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
				VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', $5::uuid)`,
				projID, planID, appRes.Approval.ID, gotHash, userID,
			); err != nil {
				t.Errorf("insert execution_job after atomic consume: %v", err)
				return
			}

			if _, err := auditSvc.RecordTx(ctx, tx, auditlog.EntryInput{
				ActorID:    &userID,
				EventType:  "approval.consumed",
				EntityType: "approvals",
				EntityID:   appRes.Approval.ID,
				ProjectID:  &projID,
				Metadata: map[string]any{
					"plan_hash":       gotHash,
					"executions_used": 1,
					"effective_state": approval.EffectiveStateConsumed,
				},
			}); err != nil {
				t.Errorf("RecordTx: %v", err)
				return
			}

			if err := tx.Commit(); err != nil {
				t.Errorf("Commit: %v", err)
				return
			}
			successes.Add(1)
		}()
	}
	wg.Wait()

	if successes.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent consumer to succeed, got %d", successes.Load())
	}

	// Verify audit chain integrity.
	if _, err := auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
}
