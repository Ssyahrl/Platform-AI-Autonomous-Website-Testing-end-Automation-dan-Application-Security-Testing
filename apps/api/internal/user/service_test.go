package user_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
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
	"github.com/sentriq/sentriq/apps/api/internal/auth/password"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

var safeUserTestDBIdentifier = regexp.MustCompile(`^sentriq_it_user_[0-9a-f]{12}$`)

func setupIsolatedUserPostgres(t *testing.T) (*sql.DB, *user.Repository, *user.ProvisioningService, *auditlog.Service) {
	t.Helper()

	baseDSN := resolveUserTestBaseDSN()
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
		t.Fatalf("generate random db suffix: %v", err)
	}
	tempDBName := "sentriq_it_user_" + hex.EncodeToString(randBytes)
	if !safeUserTestDBIdentifier.MatchString(tempDBName) {
		_ = adminDB.Close()
		t.Fatalf("invalid db identifier %q", tempDBName)
	}

	// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_user_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+tempDBName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create isolated test DB %s: %v", tempDBName, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("parse base DSN: %v", err)
	}
	parsed.Path = "/" + tempDBName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_user_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("apply Goose migrations: %v", err)
	}

	testDB, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_user_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open test DB: %v", err)
	}
	testDB.SetMaxOpenConns(10)

	t.Cleanup(func() {
		_ = testDB.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_user_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	repo, err := user.NewRepository(testDB)
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	auditSvc, err := auditlog.New(testDB)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}
	provSvc, err := user.NewProvisioningService(testDB, repo, auditSvc)
	if err != nil {
		t.Fatalf("NewProvisioningService: %v", err)
	}
	return testDB, repo, provSvc, auditSvc
}

func resolveUserTestBaseDSN() string {
	if dsn := strings.TrimSpace(os.Getenv("SENTRIQ_TEST_DB_DSN")); dsn != "" {
		return dsn
	}
	if dsn := strings.TrimSpace(os.Getenv("SENTRIQ_DB_DSN")); dsn != "" {
		return dsn
	}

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
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "SENTRIQ_DB_DSN="))
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func randomTestInputValue(t *testing.T, label string) string {
	t.Helper()
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return label + "-" + hex.EncodeToString(b)
}

func TestSeedFirstUserAndAtomicAuditTrail(t *testing.T) {
	db, repo, provSvc, auditSvc := setupIsolatedUserPostgres(t)
	ctx := context.Background()
	inputVal := randomTestInputValue(t, "qa-init")

	seeded, err := provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "  Lead.QA@Sentriq.Local  ",
		FullName: "Nadia Pratama",
		Password: inputVal,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	if seeded.Email != "lead.qa@sentriq.local" {
		t.Fatalf("expected normalized lowercase email, got %q", seeded.Email)
	}
	if seeded.Role != user.RoleQAEngineer {
		t.Fatalf("expected role=%s, got %q", user.RoleQAEngineer, seeded.Role)
	}
	if seeded.AccountStatus != user.StatusActive || !seeded.IsActive {
		t.Fatalf("expected active status, got status=%s is_active=%v", seeded.AccountStatus, seeded.IsActive)
	}

	// Verify Argon2id hash stored in DB (never plaintext) and never leaked in JSON marshaling.
	fetched, err := repo.GetByEmail(ctx, "LEAD.QA@sentriq.local")
	if err != nil {
		t.Fatalf("GetByEmail: %v", err)
	}
	if fetched.PasswordHash == nil || !strings.HasPrefix(*fetched.PasswordHash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("expected Argon2id PHC hash in DB, got %v", fetched.PasswordHash)
	}
	ok, err := password.Verify(inputVal, *fetched.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword failed against stored hash: ok=%v err=%v", ok, err)
	}

	serialized, err := json.Marshal(fetched)
	if err != nil {
		t.Fatalf("json.Marshal(User): %v", err)
	}
	if strings.Contains(string(serialized), "argon2id") || strings.Contains(string(serialized), inputVal) {
		t.Fatalf("User JSON leaked password/hash: %s", string(serialized))
	}

	// Verify repeat seed-user is rejected and leaves no duplicate audit entry.
	_, err = provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "second@sentriq.local",
		FullName: "Second QA",
		Password: randomTestInputValue(t, "qa-repeat"),
	})
	if !errors.Is(err, user.ErrSeedAlreadyCompleted) {
		t.Fatalf("expected ErrSeedAlreadyCompleted on repeat seed, got %v", err)
	}

	// Verify audit_logs entry & chain integrity, and ensure ON DELETE RESTRICT blocks hard deletion.
	logs, err := auditSvc.List(ctx, auditlog.Filter{})
	if err != nil {
		t.Fatalf("auditSvc.List: %v", err)
	}
	if logs.Pagination.TotalItems != 1 || logs.Items[0].EventType != "user.seeded" {
		t.Fatalf("expected 1 user.seeded audit log, got %+v", logs)
	}
	if logs.Items[0].ActorID == nil || *logs.Items[0].ActorID != seeded.ID {
		t.Fatalf("expected audit actor_id=%s, got %v", seeded.ID, logs.Items[0].ActorID)
	}

	if _, err := auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}

	// Hard-deleting seeded user must fail due to 00004 ON DELETE RESTRICT, whereas soft-disable works cleanly.
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1::uuid`, seeded.ID); err == nil {
		t.Fatal("expected ON DELETE RESTRICT to prevent deleting seeded user referenced in audit_logs")
	}

	txDisable, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx disable: %v", err)
	}
	disabledUser, err := repo.DisableUserTx(ctx, txDisable, seeded.ID)
	if err != nil {
		_ = txDisable.Rollback()
		t.Fatalf("DisableUserTx: %v", err)
	}
	if err := txDisable.Commit(); err != nil {
		t.Fatalf("commit disable: %v", err)
	}
	if disabledUser.AccountStatus != user.StatusDisabled || disabledUser.IsActive {
		t.Fatalf("expected disabled status, got %+v", disabledUser)
	}
	if _, err := auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain after soft-disable failed: %v", err)
	}
}

func TestConcurrentSeedOnlyCreatesOneUser(t *testing.T) {
	_, _, provSvc, auditSvc := setupIsolatedUserPostgres(t)
	ctx := context.Background()

	const contenders = 5
	start := make(chan struct{})
	var wg sync.WaitGroup
	successes := make(chan string, contenders)
	alreadySeeded := make(chan error, contenders)
	unexpectedErrs := make(chan error, contenders)

	for i := 0; i < contenders; i++ {
		candInput := randomTestInputValue(t, "cand")
		wg.Add(1)
		go func(idx int, pw string) {
			defer wg.Done()
			<-start
			u, err := provSvc.SeedFirstUser(ctx, user.ProvisionInput{
				Email:    fmt.Sprintf("seed-%d@sentriq.local", idx),
				FullName: "Concurrent Seed QA",
				Password: pw,
			})
			switch {
			case err == nil:
				successes <- u.ID
			case errors.Is(err, user.ErrSeedAlreadyCompleted):
				alreadySeeded <- err
			default:
				unexpectedErrs <- err
			}
		}(i, candInput)
	}

	close(start)
	wg.Wait()
	close(successes)
	close(alreadySeeded)
	close(unexpectedErrs)

	for err := range unexpectedErrs {
		t.Fatalf("unexpected concurrent SeedFirstUser error: %v", err)
	}
	if len(successes) != 1 || len(alreadySeeded) != contenders-1 {
		t.Fatalf("expected exactly 1 seed success and %d rejections, got %d successes and %d rejections",
			contenders-1, len(successes), len(alreadySeeded))
	}

	verifiedCount, err := auditSvc.VerifyChain(ctx)
	if err != nil || verifiedCount != 1 {
		t.Fatalf("expected 1 verified audit entry after concurrent seed race, got count=%d err=%v", verifiedCount, err)
	}
}

func TestProvisionAdditionalUserAndDuplicateRejection(t *testing.T) {
	_, _, provSvc, auditSvc := setupIsolatedUserPostgres(t)
	ctx := context.Background()

	first, err := provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "qa1@sentriq.local",
		FullName: "First QA",
		Password: randomTestInputValue(t, "qa1"),
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}

	second, err := provSvc.ProvisionUser(ctx, user.ProvisionInput{
		Email:     "qa2@sentriq.local",
		FullName:  "Second QA",
		Password:  randomTestInputValue(t, "qa2"),
		InvitedBy: &first.ID,
	})
	if err != nil {
		t.Fatalf("ProvisionUser: %v", err)
	}
	if second.InvitedBy == nil || *second.InvitedBy != first.ID {
		t.Fatalf("expected InvitedBy=%s, got %v", first.ID, second.InvitedBy)
	}
	if second.Role != user.RoleQAEngineer {
		t.Fatalf("expected single role qa_engineer, got %s", second.Role)
	}

	// Case-insensitive duplicate email must fail atomically without writing an orphan audit log.
	_, err = provSvc.ProvisionUser(ctx, user.ProvisionInput{
		Email:    "QA2@SENTRIQ.LOCAL",
		FullName: "Duplicate QA",
		Password: randomTestInputValue(t, "dup"),
	})
	if !errors.Is(err, user.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}

	// Unknown invited_by UUID must fail with ErrNotFound and write no user or audit log.
	unknownUUID := "99999999-9999-4999-8999-999999999999"
	_, err = provSvc.ProvisionUser(ctx, user.ProvisionInput{
		Email:     "qa3@sentriq.local",
		FullName:  "Third QA",
		Password:  randomTestInputValue(t, "qa3"),
		InvitedBy: &unknownUUID,
	})
	if !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown invited_by, got %v", err)
	}

	count, err := auditSvc.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected exactly 2 committed audit logs (seed + provision), got %d", count)
	}
}
