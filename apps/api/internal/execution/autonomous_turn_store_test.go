package execution_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/db/migrations"
)

type turnStoreDBFixture struct {
	dsn       string
	db        *sql.DB
	ownerID   string
	projAID   string
	projBID   string
	sessAID   string
	sessBID   string
	sessGlob  string
	execA1ID  string
	execA2ID  string
	verified  execution.VerifiedExecutionContext
	workDir   string
	issueTime time.Time
}

func createTurnTestDB(t *testing.T) (string, *sql.DB) {
	t.Helper()
	baseDSN := resolveTestDBDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect postgres admin DB: %v", err)
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		_ = adminDB.Close()
		t.Fatalf("rand.Read: %v", err)
	}
	dbName := "sentriq_it_turn_" + hex.EncodeToString(rnd[:])
	// #nosec G202 -- dbName matches ^sentriq_it_turn_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create temp db: %v", err)
	}
	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("parse base DSN: %v", err)
	}
	parsed.Path = "/" + dbName
	tempDSN := parsed.String()
	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("goose up failed: %v", err)
	}
	db, err := database.Open(ctx, tempDSN)
	if err != nil {
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open temp db: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		dropCtx, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_, _ = adminDB.ExecContext(dropCtx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
	})
	return tempDSN, db
}

func setupTurnStoreDBFixture(t *testing.T) *turnStoreDBFixture {
	t.Helper()
	dsn, db := createTurnTestDB(t)
	ctx := context.Background()

	var ownerID, projAID, projBID, tgtAID, planAID, appAID, execA1ID, execA2ID string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (email, full_name, role, account_status, is_active, is_owner)
		VALUES ('turn-qa@sentriq.local', 'Turn QA', 'qa_engineer', 'active', TRUE, TRUE)
		RETURNING id::text`).Scan(&ownerID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'Turn Proj A') RETURNING id::text`, ownerID).Scan(&projAID); err != nil {
		t.Fatalf("seed projA: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'Turn Proj B') RETURNING id::text`, ownerID).Scan(&projBID); err != nil {
		t.Fatalf("seed projB: %v", err)
	}

	var sessAID, sessBID, sessGlob string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title)
		VALUES ($1::uuid, $2::uuid, 'test_planning', 'Session A') RETURNING id::text`, projAID, ownerID).Scan(&sessAID); err != nil {
		t.Fatalf("seed sessA: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title)
		VALUES ($1::uuid, $2::uuid, 'test_planning', 'Session B') RETURNING id::text`, projBID, ownerID).Scan(&sessBID); err != nil {
		t.Fatalf("seed sessB: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO ai_sessions (project_id, user_id, session_purpose, title)
		VALUES (NULL, $1::uuid, 'assistant_chat', 'Global Session') RETURNING id::text`, ownerID).Scan(&sessGlob); err != nil {
		t.Fatalf("seed sessGlob: %v", err)
	}

	if err := db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status, is_private_lab, private_lab_endpoints)
		VALUES ($1::uuid, 'Demo', 'web_url', 'http://dummy-shop.lab:3000/', 'declared_authorized', TRUE, '[{"host":"dummy-shop.lab","ip":"172.29.0.10","port":3000}]'::jsonb)
		RETURNING id::text`, projAID).Scan(&tgtAID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	pHash := strings.Repeat("a", 64)
	if err := db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, version, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'Auto Plan', 'automation', 'functional', '["playwright"]'::jsonb, '{}'::jsonb, $3, 1, 'ready', $4::uuid)
		RETURNING id::text`, projAID, tgtAID, pHash, ownerID).Scan(&planAID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
		RETURNING id::text`, projAID, planAID, pHash, ownerID).Scan(&appAID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, timeout_seconds, attempt_number, triggered_by, target_contacted)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', 'Running', 120, 1, $5::uuid, FALSE)
		RETURNING id::text`, projAID, planAID, appAID, pHash, ownerID).Scan(&execA1ID); err != nil {
		t.Fatalf("seed execA1: %v", err)
	}
	// Mark parent Failed zero-contact so attempt=2 child is allowed by 00009 trigger.
	if _, err := db.ExecContext(ctx, `
		UPDATE execution_jobs SET status = 'Failed', target_contacted = FALSE, finished_at = NOW()
		 WHERE id = $1::uuid`, execA1ID); err != nil {
		t.Fatalf("mark execA1 failed: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (parent_execution_id, project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, timeout_seconds, attempt_number, triggered_by, target_contacted)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, 'automation', 'playwright', 'Running', 120, 2, $6::uuid, FALSE)
		RETURNING id::text`, execA1ID, projAID, planAID, appAID, pHash, ownerID).Scan(&execA2ID); err != nil {
		t.Fatalf("seed execA2: %v", err)
	}

	// Set up a verified execution context pointing to execA2 (attempt=2, currently Running).
	workDir := t.TempDir()
	verified := buildVerifiedAutonomousContext(t, workDir)
	verified.Job.ID = execA2ID
	verified.Job.ProjectID = projAID
	verified.Job.AttemptNumber = 2
	exp := time.Now().UTC().Add(12 * time.Hour)
	verified.Approval.Status = "Approved"
	verified.Approval.ExpiresAt = &exp

	return &turnStoreDBFixture{
		dsn:       dsn,
		db:        db,
		ownerID:   ownerID,
		projAID:   projAID,
		projBID:   projBID,
		sessAID:   sessAID,
		sessBID:   sessBID,
		sessGlob:  sessGlob,
		execA1ID:  execA1ID,
		execA2ID:  execA2ID,
		verified:  verified,
		workDir:   workDir,
		issueTime: time.Now().UTC(),
	}
}

func writeValidObsFile(t *testing.T, workDir, execID string, attempt int, seq uint64, obsType string) string {
	t.Helper()
	ipcDir := filepath.Join(workDir, "out", "ipc")
	if err := os.MkdirAll(ipcDir, 0o750); err != nil {
		t.Fatalf("mkdir ipc: %v", err)
	}
	stateHash := sha256.Sum256([]byte(fmt.Sprintf("state-%d", seq)))
	obs := execution.TurnObservation{
		SchemaVersion:   execution.TurnIPCSchemaVersion,
		ExecutionID:     execID,
		AttemptNumber:   attempt,
		Seq:             seq,
		ObservedURL:     "http://dummy-shop.lab:3000/",
		PageTitle:       "Dummy Shop",
		TurnStateHash:   hex.EncodeToString(stateHash[:]),
		ObservationType: obsType,
		ObservedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("marshal obs: %v", err)
	}
	p := filepath.Join(ipcDir, fmt.Sprintf("obs_%d.json", seq))
	if err := os.WriteFile(p, raw, 0o640); err != nil {
		t.Fatalf("write obs: %v", err)
	}
	return p
}

type failingTurnStore struct {
	failOnCmdIssued      bool
	afterCmdIssuedCommit func()
	inner                execution.AuthoritativeTurnStore
}

func (f *failingTurnStore) UpsertTurnTx(ctx context.Context, execID string, attempt int, rec execution.TurnRecord) error {
	if f.failOnCmdIssued && rec.State == execution.TurnStateCmdIssued {
		return errors.New("injected postgres outage")
	}
	err := f.inner.UpsertTurnTx(ctx, execID, attempt, rec)
	if err == nil && rec.State == execution.TurnStateCmdIssued && f.afterCmdIssuedCommit != nil {
		f.afterCmdIssuedCommit()
	}
	return err
}

func (f *failingTurnStore) ListTurns(ctx context.Context, projectID, execID string, attempt int) ([]execution.TurnRecord, error) {
	return f.inner.ListTurns(ctx, projectID, execID, attempt)
}

func (f *failingTurnStore) RecoverPendingTurns(ctx context.Context, execID string, attempt int, now time.Time, reason string) (int, error) {
	return f.inner.RecoverPendingTurns(ctx, execID, attempt, now, reason)
}

func TestMigration00015_UpDownAndConstraints(t *testing.T) {
	f := setupTurnStoreDBFixture(t)
	ctx := context.Background()

	// 1. Cross-project session FK MUST fail (23503).
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, session_id, state)
		VALUES ($1::uuid, $2::uuid, 1, 1, $3::uuid, 'OBSERVED')`,
		f.projAID, f.execA1ID, f.sessBID); err == nil {
		t.Fatal("expected cross-project session FK rejection")
	}

	// 2. Global (project_id IS NULL) session FK MUST fail (23503).
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, session_id, state)
		VALUES ($1::uuid, $2::uuid, 1, 1, $3::uuid, 'OBSERVED')`,
		f.projAID, f.execA1ID, f.sessGlob); err == nil {
		t.Fatal("expected global null-project session FK rejection")
	}

	// 3. Cross-attempt execution FK MUST fail (execA1ID is attempt=1, passing attempt=2).
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, state)
		VALUES ($1::uuid, $2::uuid, 2, 1, 'OBSERVED')`,
		f.projAID, f.execA1ID); err == nil {
		t.Fatal("expected cross-attempt composite FK rejection")
	}

	// 4. Out-of-scope agent_name MUST fail CHECK.
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, agent_name, state)
		VALUES ($1::uuid, $2::uuid, 1, 1, 'security_agent', 'OBSERVED')`,
		f.projAID, f.execA1ID); err == nil {
		t.Fatal("expected security_agent rejection in E7-T03 00015")
	}

	// 5. Same-project valid session INSERT succeeds; duplicate (exec, attempt, seq) fails (23505).
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, session_id, state, obs_seq)
		VALUES ($1::uuid, $2::uuid, 1, 1, $3::uuid, 'OBSERVED', 1)`,
		f.projAID, f.execA1ID, f.sessAID); err != nil {
		t.Fatalf("expected valid same-project session insert, got: %v", err)
	}
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, state)
		VALUES ($1::uuid, $2::uuid, 1, 1, 'OBSERVED')`,
		f.projAID, f.execA1ID); err == nil {
		t.Fatal("expected duplicate (exec, attempt, seq) rejection")
	}

	// 6. Retry lineage constraints:
	//    - mutating retry rejected
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, state, cmd_is_mutating, tool_retry_count, retry_of_seq, completed_at)
		VALUES ($1::uuid, $2::uuid, 1, 2, 'APPLIED', TRUE, 1, 1, NOW())`,
		f.projAID, f.execA1ID); err == nil {
		t.Fatal("expected mutating tool retry rejection")
	}
	//    - retry_of_seq >= seq rejected
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, state, cmd_is_mutating, tool_retry_count, retry_of_seq, completed_at)
		VALUES ($1::uuid, $2::uuid, 1, 2, 'APPLIED', FALSE, 1, 2, NOW())`,
		f.projAID, f.execA1ID); err == nil {
		t.Fatal("expected retry_of_seq >= seq rejection")
	}
	//    - tool_retry_count=1 without retry_of_seq rejected
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, state, cmd_is_mutating, tool_retry_count, completed_at)
		VALUES ($1::uuid, $2::uuid, 1, 2, 'APPLIED', FALSE, 1, NOW())`,
		f.projAID, f.execA1ID); err == nil {
		t.Fatal("expected tool_retry_count=1 without retry_of_seq rejection")
	}
	//    - valid read-only retry (retry_of_seq=1 < seq=2) accepted
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO autonomous_turns (project_id, execution_job_id, attempt_number, seq, state, cmd_is_mutating, tool_retry_count, retry_of_seq, completed_at)
		VALUES ($1::uuid, $2::uuid, 1, 2, 'APPLIED', FALSE, 1, 1, NOW())`,
		f.projAID, f.execA1ID); err != nil {
		t.Fatalf("expected valid read-only retry insert, got: %v", err)
	}

	// 7. Deleting ai_sessions sets ONLY session_id to NULL (ON DELETE SET NULL (session_id)).
	if _, err := f.db.ExecContext(ctx, `DELETE FROM ai_sessions WHERE id = $1::uuid`, f.sessAID); err != nil {
		t.Fatalf("delete ai_session: %v", err)
	}
	var sessAfter sql.NullString
	var projAfter string
	if err := f.db.QueryRowContext(ctx, `
		SELECT session_id::text, project_id::text FROM autonomous_turns
		 WHERE execution_job_id = $1::uuid AND attempt_number = 1 AND seq = 1`, f.execA1ID).Scan(&sessAfter, &projAfter); err != nil {
		t.Fatalf("query after session delete: %v", err)
	}
	if sessAfter.Valid || projAfter != f.projAID {
		t.Fatalf("expected session_id=NULL and project_id preserved, got sess=%v proj=%s", sessAfter, projAfter)
	}

	// 8. Verify Goose Down rolls back through 00015 (e.g. 00017 -> 00016 -> 00015 -> 00014) and re-Up restores all.
	var curVer int64
	if err := f.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = true`).Scan(&curVer); err != nil {
		t.Fatalf("query goose_db_version: %v", err)
	}
	if curVer < 15 {
		t.Fatalf("expected schema version >= 15 before down test, got %d", curVer)
	}
	for v := curVer; v >= 15; v-- {
		if err := database.RunMigrationWithFS(ctx, f.dsn, database.CommandDown, migrations.FS, "."); err != nil {
			t.Fatalf("goose down from v%d failed: %v", v, err)
		}
	}
	var exists bool
	if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'autonomous_turns')`).Scan(&exists); err != nil || exists {
		t.Fatalf("expected autonomous_turns dropped after down to 00014, exists=%v err=%v", exists, err)
	}
	if err := database.RunMigrationWithFS(ctx, f.dsn, database.CommandUp, migrations.FS, "."); err != nil {
		t.Fatalf("goose re-up to latest failed: %v", err)
	}
	if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'autonomous_turns')`).Scan(&exists); err != nil || !exists {
		t.Fatalf("expected autonomous_turns restored after re-up, exists=%v err=%v", exists, err)
	}
}

func TestAutonomousTurnPersistence_DBFirstAndRecoveryScenarios(t *testing.T) {
	ctx := context.Background()

	// Scenario A: DB failure BEFORE command staging -> ZERO cmd_1.json created!
	t.Run("db_failure_before_cmd_staging", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		failing := &failingTurnStore{failOnCmdIssued: true, inner: pgStore}
		ch, err := execution.NewStagedTurnChannel(f.workDir, f.verified, f.db, nil, failing, nil)
		if err != nil {
			t.Fatalf("NewStagedTurnChannel: %v", err)
		}
		writeValidObsFile(t, f.workDir, f.execA2ID, 2, 1, "ready")
		if _, _, err := ch.PollNextObservation(ctx); err != nil {
			t.Fatalf("PollNextObservation: %v", err)
		}

		cmdErr := ch.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq:            1,
			ExpectedObsSeq: 1,
			Action:         "goto",
			TargetURL:      "http://dummy-shop.lab:3000/items",
			Method:         "GET",
		})
		if !errors.Is(cmdErr, execution.ErrTurnPersistenceFailed) {
			t.Fatalf("expected ErrTurnPersistenceFailed, got %v", cmdErr)
		}
		if _, statErr := os.Stat(filepath.Join(f.workDir, "control", "cmd_1.json")); !os.IsNotExist(statErr) {
			t.Fatalf("cmd_1.json MUST NOT exist when DB commit fails! statErr=%v", statErr)
		}
		if ch.Ledger().LastIssuedCmdSeq != 0 {
			t.Fatalf("ledger cursor must not advance on DB failure, got %d", ch.Ledger().LastIssuedCmdSeq)
		}
	})

	// Scenario B: Filesystem failure AFTER DB commit -> DB transitions FAILED (CMD_STAGE_WRITE_FAILED, replay_blocked=true).
	t.Run("fs_failure_after_db_commit", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		ctrlPath := filepath.Join(f.workDir, "control")
		hooked := &failingTurnStore{
			inner: pgStore,
			afterCmdIssuedCommit: func() {
				// Sabotage control/ AFTER PostgreSQL has durably committed CMD_ISSUED.
				_ = os.Chmod(ctrlPath, 0o700)
				_ = os.RemoveAll(ctrlPath)
				_ = os.WriteFile(ctrlPath, []byte("blocker"), 0o400)
			},
		}
		defer func() { _ = os.Chmod(ctrlPath, 0o600) }()

		ch, err := execution.NewStagedTurnChannel(f.workDir, f.verified, f.db, nil, hooked, nil)
		if err != nil {
			t.Fatalf("NewStagedTurnChannel: %v", err)
		}
		writeValidObsFile(t, f.workDir, f.execA2ID, 2, 1, "ready")
		if _, _, err := ch.PollNextObservation(ctx); err != nil {
			t.Fatalf("PollNextObservation: %v", err)
		}

		if err := ch.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq:            1,
			ExpectedObsSeq: 1,
			Action:         "goto",
			TargetURL:      "http://dummy-shop.lab:3000/items",
			Method:         "GET",
		}); err == nil {
			t.Fatal("expected filesystem staging error")
		}
		turns, lErr := pgStore.ListTurns(ctx, f.projAID, f.execA2ID, 2)
		if lErr != nil || len(turns) != 1 {
			t.Fatalf("ListTurns: len=%d err=%v", len(turns), lErr)
		}
		if turns[0].State != execution.TurnStateFailed || turns[0].TerminationReason != execution.TerminationCmdStageWriteFailed || !turns[0].ReplayBlocked {
			t.Fatalf("expected FAILED/CMD_STAGE_WRITE_FAILED/replay_blocked=true, got %+v", turns[0])
		}
		// Replay of seq=1 MUST remain permanently blocked.
		if err := ch.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq: 1, ExpectedObsSeq: 1, Action: "goto", TargetURL: "http://dummy-shop.lab:3000/items", Method: "GET",
		}); !errors.Is(err, execution.ErrIPCReplayForbidden) {
			t.Fatalf("expected ErrIPCReplayForbidden after staging failure, got %v", err)
		}
	})

	// Scenario B2: Crash AFTER command staging (DB=CMD_ISSUED AND cmd_1.json exists on disk).
	t.Run("crash_after_command_staging", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		ch1, err := execution.NewStagedTurnChannel(f.workDir, f.verified, f.db, nil, pgStore, nil)
		if err != nil {
			t.Fatalf("NewStagedTurnChannel: %v", err)
		}
		writeValidObsFile(t, f.workDir, f.execA2ID, 2, 1, "ready")
		if _, _, err := ch1.PollNextObservation(ctx); err != nil {
			t.Fatalf("PollNextObservation: %v", err)
		}
		if err := ch1.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq: 1, ExpectedObsSeq: 1, Action: "goto", TargetURL: "http://dummy-shop.lab:3000/items", Method: "GET",
		}); err != nil {
			t.Fatalf("AuthorizeAndIssueCommand cmd_1: %v", err)
		}
		cmdPath := filepath.Join(f.workDir, "control", "cmd_1.json")
		beforeBytes, err := os.ReadFile(cmdPath)
		if err != nil {
			t.Fatalf("read staged cmd_1.json: %v", err)
		}

		// Simulate restart with fresh channel instance.
		ch2, err := execution.NewStagedTurnChannel(f.workDir, f.verified, f.db, nil, pgStore, nil)
		if err != nil {
			t.Fatalf("restart NewStagedTurnChannel: %v", err)
		}
		rep, err := ch2.ReconcileStartup(ctx, nil, func(context.Context, string, int) (bool, error) {
			return true, nil
		}, execution.FailureWorkerCrash)
		if err != nil {
			t.Fatalf("ReconcileStartup: %v", err)
		}
		if rep.IncompleteTurnsFound != 1 || rep.DivergenceDetected {
			t.Fatalf("unexpected recovery report after staged crash: %+v", rep)
		}
		afterBytes, err := os.ReadFile(cmdPath)
		if err != nil || string(afterBytes) != string(beforeBytes) {
			t.Fatalf("staged cmd_1.json must remain immutable after recovery")
		}
		if err := ch2.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq: 1, ExpectedObsSeq: 1, Action: "goto", TargetURL: "http://dummy-shop.lab:3000/items", Method: "GET",
		}); !errors.Is(err, execution.ErrIPCReplayForbidden) {
			t.Fatalf("expected ErrIPCReplayForbidden on recovered cmd_1, got %v", err)
		}
	})

	// Scenario C: Worker still running during restart -> ErrWorkerStillRunning (DB untouched!).
	// Then crash between DB commit and command staging -> closed to INCOMPLETE_TURN + replay_blocked=true.
	t.Run("worker_running_and_crash_between_db_and_stage", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		now := time.Now().UTC()
		if err := pgStore.UpsertTurnTx(ctx, f.execA2ID, 2, execution.TurnRecord{
			Seq:         1,
			ProjectID:   f.projAID,
			ObsSeq:      1,
			ObsSHA256:   strings.Repeat("b", 64),
			CmdSeq:      1,
			CmdAction:   "goto",
			State:       execution.TurnStateCmdIssued,
			ObservedAt:  now,
			CmdIssuedAt: now,
		}); err != nil {
			t.Fatalf("seed CMD_ISSUED: %v", err)
		}
		// Simulate missing turn_ledger.json and NO cmd_1.json on disk.
		ch, err := execution.NewStagedTurnChannel(f.workDir, f.verified, f.db, nil, pgStore, nil)
		if err != nil {
			t.Fatalf("NewStagedTurnChannel: %v", err)
		}
		// Worker still running -> MUST refuse recovery!
		if _, err := ch.ReconcileStartup(ctx, nil, func(context.Context, string, int) (bool, error) {
			return false, nil
		}, execution.FailureWorkerCrash); !errors.Is(err, execution.ErrWorkerStillRunning) {
			t.Fatalf("expected ErrWorkerStillRunning, got %v", err)
		}
		// Verify DB row stayed CMD_ISSUED!
		turnsBefore, _ := pgStore.ListTurns(ctx, f.projAID, f.execA2ID, 2)
		if turnsBefore[0].State != execution.TurnStateCmdIssued {
			t.Fatalf("expected turn untouched while worker running, got %s", turnsBefore[0].State)
		}

		// Now worker confirmed stopped -> recovers INCOMPLETE_TURN + rebuilds ledger from DB!
		rep, err := ch.ReconcileStartup(ctx, nil, func(context.Context, string, int) (bool, error) {
			return true, nil
		}, execution.FailureWorkerCrash)
		if err != nil {
			t.Fatalf("ReconcileStartup: %v", err)
		}
		if rep.IncompleteTurnsFound != 1 || !rep.LedgerRebuiltFromDB || rep.LastCmdSeq != 1 {
			t.Fatalf("unexpected recovery report: %+v", rep)
		}
		// Replay of seq=1 MUST fail.
		if err := ch.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq: 1, ExpectedObsSeq: 1, Action: "goto", TargetURL: "http://dummy-shop.lab:3000/", Method: "GET",
		}); !errors.Is(err, execution.ErrIPCReplayForbidden) {
			t.Fatalf("expected ErrIPCReplayForbidden on recovered seq=1, got %v", err)
		}
	})

	// Scenario D: Corrupted turn_ledger.json + invalid/unacked obs_2.json + orphan cmd_2.json divergence!
	t.Run("corrupt_ledger_orphan_cmd_and_unacked_obs", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		now := time.Now().UTC()
		// Authoritative DB has ONLY seq=1 (obs_seq=1, cmd_seq=1, APPLIED).
		if err := pgStore.UpsertTurnTx(ctx, f.execA2ID, 2, execution.TurnRecord{
			Seq:         1,
			ProjectID:   f.projAID,
			ObsSeq:      1,
			ObsSHA256:   strings.Repeat("c", 64),
			CmdSeq:      1,
			CmdAction:   "goto",
			State:       execution.TurnStateApplied,
			ObservedAt:  now,
			CmdIssuedAt: now,
			CompletedAt: now,
		}); err != nil {
			t.Fatalf("seed APPLIED seq=1: %v", err)
		}
		// Corrupt turn_ledger.json.
		stateDir := filepath.Join(f.workDir, "state")
		_ = os.MkdirAll(stateDir, 0o700)
		if err := os.WriteFile(filepath.Join(stateDir, "turn_ledger.json"), []byte("{not valid json"), 0o600); err != nil {
			t.Fatalf("write corrupt ledger: %v", err)
		}
		// Stage unacked valid obs_2.json and corrupt obs_3.json.
		writeValidObsFile(t, f.workDir, f.execA2ID, 2, 2, "action_result")
		_ = os.WriteFile(filepath.Join(f.workDir, "out", "ipc", "obs_3.json"), []byte("bad-json"), 0o640)
		// Stage orphan cmd_2.json on disk WITHOUT any DB row!
		ctrlDir := filepath.Join(f.workDir, "control")
		_ = os.MkdirAll(ctrlDir, 0o755)
		_ = os.WriteFile(filepath.Join(ctrlDir, "cmd_2.json"), []byte(`{"action":"stop"}`), 0o444)
		_ = os.Chmod(ctrlDir, 0o555)

		ch, err := execution.NewStagedTurnChannel(f.workDir, f.verified, f.db, nil, pgStore, nil)
		if err != nil {
			t.Fatalf("NewStagedTurnChannel should tolerate corrupt mirror with authoritative DB: %v", err)
		}
		rep, recErr := ch.ReconcileStartup(ctx, nil, func(context.Context, string, int) (bool, error) {
			return true, nil
		}, execution.FailureWorkerCrash)
		if !errors.Is(recErr, execution.ErrIPCLedgerDivergence) {
			t.Fatalf("expected ErrIPCLedgerDivergence, got %v", recErr)
		}
		if !rep.DivergenceDetected || len(rep.OrphanCommandsFound) != 1 || rep.OrphanCommandsFound[0] != 2 {
			t.Fatalf("expected orphan cmd [2], got %+v", rep)
		}
		// LastAckedObsSeq MUST NOT advance merely because obs_2.json / obs_3.json exist on disk!
		if rep.LastObsSeq != 1 || ch.Ledger().LastAckedObsSeq != 1 {
			t.Fatalf("LastAckedObsSeq must stay 1 (DB authoritative), got rep=%d ledger=%d", rep.LastObsSeq, ch.Ledger().LastAckedObsSeq)
		}
		if len(rep.InvalidObsFiles) != 1 || rep.InvalidObsFiles[0] != "obs_3.json" {
			t.Fatalf("expected invalid obs [obs_3.json], got %+v", rep.InvalidObsFiles)
		}
		if len(rep.ValidUnackedObsSeqs) != 1 || rep.ValidUnackedObsSeqs[0] != 2 {
			t.Fatalf("expected valid unacked obs [2], got %+v", rep.ValidUnackedObsSeqs)
		}
		if !rep.LedgerRebuiltFromDB {
			t.Fatalf("expected corrupt ledger rebuilt from DB, got %+v", rep)
		}
		// Attempting to issue cmd_2 after orphan divergence MUST be blocked as replay!
		if err := ch.AuthorizeAndIssueCommand(ctx, f.issueTime, execution.TurnCommand{
			Seq: 2, ExpectedObsSeq: 1, Action: "stop", StopReason: "halt",
		}); !errors.Is(err, execution.ErrIPCReplayForbidden) {
			t.Fatalf("expected ErrIPCReplayForbidden on orphan seq=2, got %v", err)
		}
	})

	// Scenario E: State regression & replay_blocked unlock MUST fail closed in PGAutonomousTurnStore.
	t.Run("state_regression_and_replay_unlock_rejected", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		now := time.Now().UTC()
		if err := pgStore.UpsertTurnTx(ctx, f.execA2ID, 2, execution.TurnRecord{
			Seq:               1,
			ProjectID:         f.projAID,
			CmdSeq:            1,
			CmdAction:         "goto",
			State:             execution.TurnStateEnvelopeStop,
			TerminationReason: planhash.ErrCodeEnvelopeExpansionRequiresApproval,
			ReplayBlocked:     true,
			CompletedAt:       now,
		}); err != nil {
			t.Fatalf("insert ENVELOPE_STOP: %v", err)
		}
		// Try clearing replay_blocked or regressing to OBSERVED.
		err := pgStore.UpsertTurnTx(ctx, f.execA2ID, 2, execution.TurnRecord{
			Seq:           1,
			ProjectID:     f.projAID,
			State:         execution.TurnStateObserved,
			ReplayBlocked: false,
		})
		if !errors.Is(err, execution.ErrTurnStateRegression) {
			t.Fatalf("expected ErrTurnStateRegression, got %v", err)
		}
	})
	// Scenario F: uint64 sequence overflow (> math.MaxInt64) MUST fail closed instead of wrapping negative.
	t.Run("uint64_sequence_overflow_rejected", func(t *testing.T) {
		f := setupTurnStoreDBFixture(t)
		pgStore, _ := execution.NewPGAutonomousTurnStore(f.db)
		const overflow = uint64(1) << 63 // math.MaxInt64 + 1
		cases := []execution.TurnRecord{
			{Seq: overflow, ProjectID: f.projAID, State: execution.TurnStateObserved},
			{Seq: 1, ObsSeq: overflow, ProjectID: f.projAID, State: execution.TurnStateObserved},
			{Seq: 1, CmdSeq: overflow, ProjectID: f.projAID, State: execution.TurnStateObserved},
			{Seq: 1, RetryOfSeq: overflow, ProjectID: f.projAID, State: execution.TurnStateObserved},
		}
		for i, rec := range cases {
			if err := pgStore.UpsertTurnTx(ctx, f.execA2ID, 2, rec); !errors.Is(err, execution.ErrTurnPersistenceFailed) {
				t.Fatalf("case %d: expected ErrTurnPersistenceFailed on overflow seq, got %v", i, err)
			}
		}
	})
}
