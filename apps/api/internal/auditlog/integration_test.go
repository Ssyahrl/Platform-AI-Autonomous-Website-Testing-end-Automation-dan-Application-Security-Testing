package auditlog_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/database"
)

var safeDBIdentifier = regexp.MustCompile(`^sentriq_it_audit_[0-9a-f]{12}$`)

func setupIsolatedPostgres(t *testing.T) (*sql.DB, *auditlog.Service) {
	t.Helper()

	baseDSN := resolveTestBaseDSN()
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
		t.Fatalf("generate random test db suffix: %v", err)
	}
	tempDBName := "sentriq_it_audit_" + hex.EncodeToString(randBytes)
	if !safeDBIdentifier.MatchString(tempDBName) {
		_ = adminDB.Close()
		t.Fatalf("invalid generated db identifier %q", tempDBName)
	}

	// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_audit_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+tempDBName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create isolated test database %s: %v", tempDBName, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("parse base DSN URL: %v", err)
	}
	parsed.Path = "/" + tempDBName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_audit_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("apply Goose migrations to isolated test DB: %v", err)
	}

	testDB, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_audit_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open isolated test DB pool: %v", err)
	}
	testDB.SetMaxOpenConns(16)
	testDB.SetMaxIdleConns(16)

	t.Cleanup(func() {
		_ = testDB.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_audit_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	svc, err := auditlog.New(testDB)
	if err != nil {
		t.Fatalf("init auditlog.Service: %v", err)
	}
	return testDB, svc
}

func resolveTestBaseDSN() string {
	if dsn := strings.TrimSpace(os.Getenv("SENTRIQ_TEST_DB_DSN")); dsn != "" {
		return dsn
	}
	if dsn := strings.TrimSpace(os.Getenv("SENTRIQ_DB_DSN")); dsn != "" {
		return dsn
	}

	// Fallback to workspace .env when tests are invoked via plain `go test ./...` without sourcing .env.
	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() {
		_ = f.Close()
	}()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "SENTRIQ_DB_DSN="))
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func seedTestUser(t *testing.T, db *sql.DB, email string) string {
	t.Helper()
	var userID string
	err := db.QueryRowContext(
		context.Background(),
		`INSERT INTO users (email, full_name, role, account_status)
		 VALUES ($1, $2, 'qa_engineer', 'active')
		 RETURNING id::text`,
		email,
		"Integration Test QA",
	).Scan(&userID)
	if err != nil {
		t.Fatalf("seed test user %s: %v", email, err)
	}
	return userID
}

func TestPostgresAuditLogInsertImmutabilityAndChainLinkage(t *testing.T) {
	db, svc := setupIsolatedPostgres(t)
	ctx := context.Background()

	actorID := seedTestUser(t, db, "qa1@sentriq.local")
	actorIP := "127.0.0.1"

	// 1. Insert audit log succeeds & 4. Hash has 64-char hex format.
	first, err := svc.Record(ctx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    &actorIP,
		EventType:  "user.seeded",
		EntityType: "users",
		EntityID:   actorID,
		Metadata: map[string]any{
			"role":   "qa_engineer",
			"source": "cli",
		},
	})
	if err != nil {
		t.Fatalf("Record first entry: %v", err)
	}
	if first.ID < 1 {
		t.Fatalf("expected positive ID, got %d", first.ID)
	}
	if first.PrevHash != nil {
		t.Fatalf("expected nil PrevHash on first record, got %v", *first.PrevHash)
	}
	if len(first.EntryHash) != 64 || !auditlog.IsValidSHA256Hex(first.EntryHash) {
		t.Fatalf("expected 64-char lowercase hex EntryHash, got %q", first.EntryHash)
	}

	// 5. Second record has prev_hash pointing to first record's entry_hash.
	second, err := svc.Record(ctx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    &actorIP,
		EventType:  "auth.login",
		EntityType: "users",
		EntityID:   actorID,
		Metadata: map[string]any{
			"method": "password",
		},
	})
	if err != nil {
		t.Fatalf("Record second entry: %v", err)
	}
	if second.PrevHash == nil || *second.PrevHash != first.EntryHash {
		t.Fatalf("expected second.PrevHash=%s, got %v", first.EntryHash, second.PrevHash)
	}
	if len(second.EntryHash) != 64 || !auditlog.IsValidSHA256Hex(second.EntryHash) {
		t.Fatalf("expected 64-char lowercase hex EntryHash on second record, got %q", second.EntryHash)
	}

	// 2. UPDATE rejected by PostgreSQL trigger.
	if _, err := db.ExecContext(ctx, `UPDATE audit_logs SET event_type = 'tampered.event' WHERE id = $1`, first.ID); err == nil {
		t.Fatal("expected PostgreSQL trigger to reject UPDATE on audit_logs, but UPDATE succeeded")
	}

	// 3. DELETE rejected by PostgreSQL trigger.
	if _, err := db.ExecContext(ctx, `DELETE FROM audit_logs WHERE id = $1`, first.ID); err == nil {
		t.Fatal("expected PostgreSQL trigger to reject DELETE on audit_logs, but DELETE succeeded")
	}

	// Bonus: TRUNCATE rejected by PostgreSQL trigger.
	if _, err := db.ExecContext(ctx, `TRUNCATE TABLE audit_logs`); err == nil {
		t.Fatal("expected PostgreSQL trigger to reject TRUNCATE on audit_logs, but TRUNCATE succeeded")
	}

	// Verify 00004 ON DELETE RESTRICT prevents deleting a user referenced by audit_logs.actor_id
	// (preventing implicit SET NULL mutation that would violate append-only & entry_hash integrity).
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1::uuid`, actorID); err == nil {
		t.Fatal("expected ON DELETE RESTRICT on audit_logs_actor_id_fkey to reject deleting an audited user")
	}

	// Bonus: verify uq_users_invitation_token_hash partial unique index created in 00003.
	dupHash := strings.Repeat("c", 64)
	if _, err := db.ExecContext(
		ctx,
		`INSERT INTO users (email, full_name, role, account_status, invitation_token_hash)
		 VALUES ('inv1@sentriq.local', 'Invited 1', 'qa_engineer', 'invited', $1)`,
		dupHash,
	); err != nil {
		t.Fatalf("insert first invited user with token hash: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`INSERT INTO users (email, full_name, role, account_status, invitation_token_hash)
		 VALUES ('inv2@sentriq.local', 'Invited 2', 'qa_engineer', 'invited', $1)`,
		dupHash,
	); err == nil {
		t.Fatal("expected uq_users_invitation_token_hash to reject duplicate non-null invitation_token_hash")
	}

	// 7. Verify integrity of full persisted hash chain.
	verifiedCount, err := svc.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if verifiedCount != 2 {
		t.Fatalf("expected 2 verified entries, got %d", verifiedCount)
	}
}

func TestPostgresConcurrentWritesNoFork(t *testing.T) {
	db, svc := setupIsolatedPostgres(t)
	ctx := context.Background()

	actorID := seedTestUser(t, db, "concurrent@sentriq.local")
	// Force identical CreatedAt timestamp across all concurrent writers to prove
	// ordering and hash chaining never rely on wall-clock timestamps alone.
	sharedTimestamp := time.Date(2026, 12, 9, 9, 0, 0, 123456000, time.UTC)

	const goroutines = 10
	const writesPerGoroutine = 3
	const totalExpected = goroutines * writesPerGoroutine

	startBarrier := make(chan struct{})
	errCh := make(chan error, totalExpected)
	var wg sync.WaitGroup

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			<-startBarrier
			for w := 0; w < writesPerGoroutine; w++ {
				_, err := svc.Record(ctx, auditlog.EntryInput{
					ActorID:    &actorID,
					EventType:  "concurrent.write",
					EntityType: "execution_jobs",
					EntityID:   fmt.Sprintf("worker-%d-item-%d", workerIdx, w),
					Metadata: map[string]any{
						"worker": workerIdx,
						"seq":    w,
					},
					CreatedAt: sharedTimestamp,
				})
				if err != nil {
					errCh <- err
				}
			}
		}(g)
	}

	close(startBarrier)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent Record error: %v", err)
	}

	// 6 & 7. Verify all 30 concurrent writes formed a single linear chain without forks.
	count, err := svc.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain after 10 concurrent goroutines failed: %v", err)
	}
	if count != totalExpected {
		t.Fatalf("expected %d entries, got %d", totalExpected, count)
	}

	// Explicitly assert zero duplicate prev_hash values and zero duplicate entry_hash values in SQL.
	var distinctPrevHashes, nonNullPrevHashes, distinctEntryHashes int
	err = db.QueryRowContext(
		ctx,
		`SELECT
			COUNT(DISTINCT prev_hash),
			COUNT(prev_hash),
			COUNT(DISTINCT entry_hash)
		 FROM audit_logs`,
	).Scan(&distinctPrevHashes, &nonNullPrevHashes, &distinctEntryHashes)
	if err != nil {
		t.Fatalf("inspect distinct hashes: %v", err)
	}
	if nonNullPrevHashes != totalExpected-1 {
		t.Fatalf("expected %d non-null prev_hash rows (1 genesis), got %d", totalExpected-1, nonNullPrevHashes)
	}
	if distinctPrevHashes != nonNullPrevHashes {
		t.Fatalf("fork detected: %d distinct prev_hash values across %d non-genesis rows", distinctPrevHashes, nonNullPrevHashes)
	}
	if distinctEntryHashes != totalExpected {
		t.Fatalf("expected %d distinct entry_hash values, got %d", totalExpected, distinctEntryHashes)
	}
}

func TestPostgresRecordTxOwnershipAndRollbackSafety(t *testing.T) {
	db, svc := setupIsolatedPostgres(t)
	ctx := context.Background()

	// Seed genesis record.
	genesis, err := svc.Record(ctx, auditlog.EntryInput{
		EventType:  "system.boot",
		EntityType: "system",
		EntityID:   "node-1",
	})
	if err != nil {
		t.Fatalf("seed genesis record: %v", err)
	}

	// 8. Rolled-back transaction must leave zero audit records and must not corrupt the chain.
	txRollback, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx rollback test: %v", err)
	}
	if _, err := svc.RecordTx(ctx, txRollback, auditlog.EntryInput{
		EventType:  "user.aborted_action",
		EntityType: "users",
		EntityID:   "temp-user",
	}); err != nil {
		_ = txRollback.Rollback()
		t.Fatalf("RecordTx before rollback: %v", err)
	}
	if err := txRollback.Rollback(); err != nil {
		t.Fatalf("txRollback.Rollback: %v", err)
	}

	resAfterRollback, err := svc.List(ctx, auditlog.Filter{})
	if err != nil {
		t.Fatalf("List after rollback: %v", err)
	}
	if resAfterRollback.Pagination.TotalItems != 1 {
		t.Fatalf("expected 1 record after rollback, got %d", resAfterRollback.Pagination.TotalItems)
	}

	// 9. RecordTx uses the supplied transaction and does NOT commit on its own.
	txCommit, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx commit test: %v", err)
	}
	pendingEntry, err := svc.RecordTx(ctx, txCommit, auditlog.EntryInput{
		EventType:  "user.provisioned",
		EntityType: "users",
		EntityID:   "user-2",
		Metadata:   map[string]any{"via": "RecordTx"},
	})
	if err != nil {
		_ = txCommit.Rollback()
		t.Fatalf("RecordTx pending commit: %v", err)
	}

	// Outside txCommit, uncommitted entry must NOT be visible yet!
	outsideBeforeCommit, err := svc.List(ctx, auditlog.Filter{})
	if err != nil {
		_ = txCommit.Rollback()
		t.Fatalf("List outside uncommitted tx: %v", err)
	}
	if outsideBeforeCommit.Pagination.TotalItems != 1 {
		_ = txCommit.Rollback()
		t.Fatalf("RecordTx committed prematurely: expected 1 visible row before tx.Commit, got %d", outsideBeforeCommit.Pagination.TotalItems)
	}

	// Caller commits txCommit; row becomes visible and links cleanly to genesis (not the rolled-back row!).
	if err := txCommit.Commit(); err != nil {
		t.Fatalf("txCommit.Commit: %v", err)
	}
	if pendingEntry.PrevHash == nil || *pendingEntry.PrevHash != genesis.EntryHash {
		t.Fatalf("expected committed entry prev_hash=%s (genesis), got %v", genesis.EntryHash, pendingEntry.PrevHash)
	}

	verifiedCount, err := svc.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain after rollback + commit: %v", err)
	}
	if verifiedCount != 2 {
		t.Fatalf("expected 2 verified entries, got %d", verifiedCount)
	}

	// Passing nil tx must fail with ErrNilTx.
	if _, err := svc.RecordTx(ctx, nil, auditlog.EntryInput{
		EventType:  "invalid.nil_tx",
		EntityType: "system",
		EntityID:   "none",
	}); !errors.Is(err, auditlog.ErrNilTx) {
		t.Fatalf("expected ErrNilTx, got %v", err)
	}
}

func TestPostgresListFilteringAndPagination(t *testing.T) {
	db, svc := setupIsolatedPostgres(t)
	ctx := context.Background()

	actorA := seedTestUser(t, db, "actor-a@sentriq.local")
	actorB := seedTestUser(t, db, "actor-b@sentriq.local")
	proj1 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	proj2 := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	baseTime := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	seedInputs := []auditlog.EntryInput{
		{ActorID: &actorA, ProjectID: &proj1, EventType: "project.created", EntityType: "projects", EntityID: proj1, CreatedAt: baseTime},
		{ActorID: &actorA, ProjectID: &proj1, EventType: "approval.approved", EntityType: "approvals", EntityID: "apr-1", CreatedAt: baseTime.Add(1 * time.Minute)},
		{ActorID: &actorA, ProjectID: &proj1, EventType: "approval.approved", EntityType: "approvals", EntityID: "apr-2", CreatedAt: baseTime.Add(2 * time.Minute)},
		{ActorID: &actorB, ProjectID: &proj2, EventType: "project.created", EntityType: "projects", EntityID: proj2, CreatedAt: baseTime.Add(3 * time.Minute)},
		{ActorID: &actorA, ProjectID: &proj1, EventType: "execution.completed", EntityType: "execution_jobs", EntityID: "exec-1", CreatedAt: baseTime.Add(4 * time.Minute)},
	}

	for i, in := range seedInputs {
		if _, err := svc.Record(ctx, in); err != nil {
			t.Fatalf("seed record %d: %v", i, err)
		}
	}

	// 10a. Pagination across all 5 items (Limit=2 -> 3 pages, descending ID order).
	page1, err := svc.List(ctx, auditlog.Filter{Page: 1, Limit: 2})
	if err != nil {
		t.Fatalf("List page 1: %v", err)
	}
	if page1.Pagination.TotalItems != 5 || page1.Pagination.TotalPages != 3 || len(page1.Items) != 2 {
		t.Fatalf("unexpected page1 pagination: %+v (len=%d)", page1.Pagination, len(page1.Items))
	}
	if page1.Items[0].EntityID != "exec-1" || page1.Items[1].EntityID != proj2 {
		t.Fatalf("unexpected descending order on page 1: %s, %s", page1.Items[0].EntityID, page1.Items[1].EntityID)
	}

	page3, err := svc.List(ctx, auditlog.Filter{Page: 3, Limit: 2})
	if err != nil {
		t.Fatalf("List page 3: %v", err)
	}
	if len(page3.Items) != 1 || page3.Items[0].EntityID != proj1 {
		t.Fatalf("unexpected page 3 items: %+v", page3.Items)
	}

	// 10b. Filter by ProjectID + EventType.
	evType := "approval.approved"
	filteredProjEvent, err := svc.List(ctx, auditlog.Filter{
		ProjectID: &proj1,
		EventType: &evType,
	})
	if err != nil {
		t.Fatalf("List by ProjectID+EventType: %v", err)
	}
	if filteredProjEvent.Pagination.TotalItems != 2 {
		t.Fatalf("expected 2 approval.approved items in proj1, got %d", filteredProjEvent.Pagination.TotalItems)
	}

	// 10c. Filter by ActorID.
	filteredActorB, err := svc.List(ctx, auditlog.Filter{ActorID: &actorB})
	if err != nil {
		t.Fatalf("List by ActorID: %v", err)
	}
	if filteredActorB.Pagination.TotalItems != 1 || filteredActorB.Items[0].ProjectID == nil || *filteredActorB.Items[0].ProjectID != proj2 {
		t.Fatalf("unexpected ActorB filter result: %+v", filteredActorB)
	}

	// 10d. Filter by From / To time window (minutes 1..3 inclusive -> 3 records).
	from := baseTime.Add(1 * time.Minute)
	to := baseTime.Add(3 * time.Minute)
	filteredWindow, err := svc.List(ctx, auditlog.Filter{From: &from, To: &to})
	if err != nil {
		t.Fatalf("List by From/To: %v", err)
	}
	if filteredWindow.Pagination.TotalItems != 3 {
		t.Fatalf("expected 3 items in [1m..3m] window, got %d", filteredWindow.Pagination.TotalItems)
	}
}
