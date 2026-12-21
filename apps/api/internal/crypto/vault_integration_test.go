package crypto_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/database"
)

var safeVaultTestDBIdent = regexp.MustCompile(`^sentriq_it_vault_[0-9a-f]{12}$`)

func resolveVaultTestBaseDSN() string {
	for _, key := range []string{"SENTRIQ_TEST_DB_DSN", "SENTRIQ_DB_DSN"} {
		if v := os.Getenv(key); v != "" {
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
		line := sc.Text()
		if len(line) > 15 && line[:15] == "SENTRIQ_DB_DSN=" {
			val := line[15:]
			if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
				val = val[1 : len(val)-1]
			}
			return val
		}
	}
	return ""
}

func setupVaultPostgresDB(t *testing.T) *sql.DB {
	t.Helper()

	baseDSN := resolveVaultTestBaseDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect PostgreSQL admin DB: %v", err)
	}

	rb := make([]byte, 6)
	if _, err := rand.Read(rb); err != nil {
		_ = adminDB.Close()
		t.Fatalf("rand.Read: %v", err)
	}
	dbName := "sentriq_it_vault_" + hex.EncodeToString(rb)
	if !safeVaultTestDBIdent.MatchString(dbName) {
		_ = adminDB.Close()
		t.Fatalf("invalid db name %q", dbName)
	}

	// #nosec G202 -- dbName strictly matches ^sentriq_it_vault_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("CREATE DATABASE %s: %v", dbName, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("url.Parse: %v", err)
	}
	parsed.Path = "/" + dbName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- dbName strictly matches ^sentriq_it_vault_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("apply migrations: %v", err)
	}

	db, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- dbName strictly matches ^sentriq_it_vault_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open test DB: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- dbName strictly matches ^sentriq_it_vault_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
	})
	return db
}

func TestVaultPostgresPersistenceAndSwapRejection(t *testing.T) {
	db := setupVaultPostgresDB(t)
	ctx := context.Background()

	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}

	// Create owner, two projects, two targets, and two target_accounts.
	var userID, projA, projB string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, password_hash, role, account_status, is_active)
		 VALUES ('vault-qa@sentriq.local', 'Vault Tester', 'argon2id-test', 'qa_engineer', 'active', TRUE)
		 RETURNING id::text`,
	).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Proj Vault A') RETURNING id::text`, userID,
	).Scan(&projA); err != nil {
		t.Fatalf("insert projA: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, 'Proj Vault B') RETURNING id::text`, userID,
	).Scan(&projB); err != nil {
		t.Fatalf("insert projB: %v", err)
	}

	const (
		targetAID = "11111111-1111-4111-8111-111111111111"
		targetBID = "22222222-2222-4222-8222-222222222222"
		acc1ID    = "33333333-3333-4333-8333-333333333333"
		acc2ID    = "44444444-4444-4444-8444-444444444444"
	)

	tokenBytes := make([]byte, 12)
	if _, err := rand.Read(tokenBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	targetToken := hex.EncodeToString(tokenBytes)
	targetSecretA := `{"type":"bearer","token":"` + targetToken + `"}`
	ctTargetA, nonceTargetA, err := vault.EncryptString(targetSecretA, crypto.AADContext{
		Table:     crypto.TableProjectTargets,
		RecordID:  targetAID,
		ProjectID: projA,
	})
	if err != nil {
		t.Fatalf("encrypt targetA config: %v", err)
	}
	if bytes.Contains(ctTargetA, []byte(targetToken)) {
		t.Fatal("ciphertext must never contain plaintext secret")
	}

	if _, err := db.ExecContext(ctx,
		`INSERT INTO project_targets (id, project_id, target_type, name, web_url, authorization_status, auth_config_encrypted, auth_config_nonce)
		 VALUES ($1, $2, 'web_url', 'Target A', 'https://target-a.example', 'declared_authorized', $3, $4)`,
		targetAID, projA, ctTargetA, nonceTargetA,
	); err != nil {
		t.Fatalf("insert targetA: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO project_targets (id, project_id, target_type, name, web_url, authorization_status)
		 VALUES ($1, $2, 'web_url', 'Target B', 'https://target-b.example', 'declared_authorized')`,
		targetBID, projB,
	); err != nil {
		t.Fatalf("insert targetB: %v", err)
	}

	pass1 := "TargetAccountSecret1!"
	pass2 := "TargetAccountSecret2!"
	ctAcc1, nAcc1, err := vault.EncryptString(pass1, crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  acc1ID,
		ProjectID: projA,
	})
	if err != nil {
		t.Fatalf("encrypt acc1 password: %v", err)
	}
	ctAcc2, nAcc2, err := vault.EncryptString(pass2, crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  acc2ID,
		ProjectID: projB,
	})
	if err != nil {
		t.Fatalf("encrypt acc2 password: %v", err)
	}

	if _, err := db.ExecContext(ctx,
		`INSERT INTO target_accounts (id, project_id, target_id, account_label, email, password_encrypted, password_nonce, account_origin, created_by)
		 VALUES ($1, $2, $3, 'acct-a', 'a@target.test', $4, $5, 'manual', $6)`,
		acc1ID, projA, targetAID, ctAcc1, nAcc1, userID,
	); err != nil {
		t.Fatalf("insert acc1: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO target_accounts (id, project_id, target_id, account_label, email, password_encrypted, password_nonce, account_origin, created_by)
		 VALUES ($1, $2, $3, 'acct-b', 'b@target.test', $4, $5, 'manual', $6)`,
		acc2ID, projB, targetBID, ctAcc2, nAcc2, userID,
	); err != nil {
		t.Fatalf("insert acc2: %v", err)
	}

	// Read back encrypted columns from PostgreSQL and decrypt using authoritative AAD.
	var dbCTTarget, dbNonceTarget []byte
	if err := db.QueryRowContext(ctx,
		`SELECT auth_config_encrypted, auth_config_nonce FROM project_targets WHERE id = $1`, targetAID,
	).Scan(&dbCTTarget, &dbNonceTarget); err != nil {
		t.Fatalf("query targetA encrypted config: %v", err)
	}
	gotTargetSecret, err := vault.DecryptString(dbCTTarget, dbNonceTarget, crypto.AADContext{
		Table:     crypto.TableProjectTargets,
		RecordID:  targetAID,
		ProjectID: projA,
	})
	if err != nil || gotTargetSecret != targetSecretA {
		t.Fatalf("decrypt targetA failed: err=%v", err)
	}

	var dbCT1, dbN1, dbCT2, dbN2 []byte
	if err := db.QueryRowContext(ctx,
		`SELECT password_encrypted, password_nonce FROM target_accounts WHERE id = $1`, acc1ID,
	).Scan(&dbCT1, &dbN1); err != nil {
		t.Fatalf("query acc1: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`SELECT password_encrypted, password_nonce FROM target_accounts WHERE id = $1`, acc2ID,
	).Scan(&dbCT2, &dbN2); err != nil {
		t.Fatalf("query acc2: %v", err)
	}

	gotPass1, err := vault.DecryptString(dbCT1, dbN1, crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  acc1ID,
		ProjectID: projA,
	})
	if err != nil || gotPass1 != pass1 {
		t.Fatalf("decrypt acc1 failed: %v", err)
	}

	// Simulate DB ciphertext swap: copy acc2's ciphertext/nonce onto acc1's row in PostgreSQL.
	// Decryption using acc1's AAD context MUST fail (proving cross-record/cross-project swap detection).
	if _, err := db.ExecContext(ctx,
		`UPDATE target_accounts SET password_encrypted = $1, password_nonce = $2 WHERE id = $3`,
		dbCT2, dbN2, acc1ID,
	); err != nil {
		t.Fatalf("simulate ciphertext swap update: %v", err)
	}
	var swappedCT, swappedN []byte
	if err := db.QueryRowContext(ctx,
		`SELECT password_encrypted, password_nonce FROM target_accounts WHERE id = $1`, acc1ID,
	).Scan(&swappedCT, &swappedN); err != nil {
		t.Fatalf("query swapped acc1: %v", err)
	}
	if _, err := vault.DecryptString(swappedCT, swappedN, crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  acc1ID,
		ProjectID: projA,
	}); !errors.Is(err, crypto.ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed after DB ciphertext swap, got %v", err)
	}
}
