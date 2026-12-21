package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/database"
)

var safeCLITestDBIdentifier = regexp.MustCompile(`^sentriq_it_cli_[0-9a-f]{12}$`)

func setupIsolatedCLIPostgresDSN(t *testing.T) string {
	t.Helper()

	baseDSN := resolveCLITestBaseDSN()
	if baseDSN == "" {
		t.Fatal("CLI integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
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
	tempDBName := "sentriq_it_cli_" + hex.EncodeToString(randBytes)
	if !safeCLITestDBIdentifier.MatchString(tempDBName) {
		_ = adminDB.Close()
		t.Fatalf("invalid db identifier %q", tempDBName)
	}

	// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_cli_[0-9a-f]{12}$.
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
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_cli_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("apply Goose migrations: %v", err)
	}

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- tempDBName is strictly validated against ^sentriq_it_cli_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+tempDBName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	return tempDSN
}

func resolveCLITestBaseDSN() string {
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

func TestCLIRejectsPasswordInProcessArgumentsWithoutLeakingSecret(t *testing.T) {
	forbiddenVariants := [][]string{
		{"seed-user", "--email", "qa@sentriq.local", "--full-name", "QA", "--password", "TopSecretValue123!"},
		{"seed-user", "--email", "qa@sentriq.local", "--full-name", "QA", "--password=TopSecretValue123!"},
		{"provision-user", "--email", "qa@sentriq.local", "--full-name", "QA", "-pass=TopSecretValue123!"},
		{"provision-user", "--email", "qa@sentriq.local", "--full-name", "QA", "-p", "TopSecretValue123!"},
	}

	for _, args := range forbiddenVariants {
		var stdout, stderr bytes.Buffer
		code := Run(
			context.Background(),
			args,
			strings.NewReader(""),
			&stdout,
			&stderr,
			func(string) string { return "" },
			func() bool { return false },
			nil,
		)
		if code != exitUsageErr {
			t.Fatalf("expected exit code %d for args %v, got %d", exitUsageErr, args[:2], code)
		}
		if strings.Contains(stdout.String(), "TopSecretValue123!") || strings.Contains(stderr.String(), "TopSecretValue123!") {
			t.Fatal("CLI leaked secret password value into stdout/stderr")
		}
	}
}

func randomCLIInput(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return prefix + "-" + hex.EncodeToString(b)
}

func TestCLISeedAndProvisionEndToEndWithPostgres(t *testing.T) {
	tempDSN := setupIsolatedCLIPostgresDSN(t)
	envLookup := func(k string) string {
		if k == "SENTRIQ_DB_DSN" {
			return tempDSN
		}
		return ""
	}

	seedInput := randomCLIInput(t, "cli-seed")
	var stdout, stderr bytes.Buffer
	code := Run(
		context.Background(),
		[]string{"seed-user", "--email", "cli-seed@sentriq.local", "--full-name", "CLI Seed QA", "--password-stdin"},
		strings.NewReader(seedInput+"\n"),
		&stdout,
		&stderr,
		envLookup,
		func() bool { return false },
		nil,
	)
	if code != exitOK {
		t.Fatalf("expected seed-user exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), seedInput) || strings.Contains(stderr.String(), seedInput) {
		t.Fatal("CLI output leaked seed password")
	}

	var seedOut cliOutput
	if err := json.Unmarshal(stdout.Bytes(), &seedOut); err != nil {
		t.Fatalf("decode seed JSON output: %v", err)
	}
	if seedOut.Role != "qa_engineer" || seedOut.AccountStatus != "active" || seedOut.AuditEvent != "user.seeded" {
		t.Fatalf("unexpected seed output: %+v", seedOut)
	}

	// Second seed-user call must fail with exit 1.
	stdout.Reset()
	stderr.Reset()
	codeRepeat := Run(
		context.Background(),
		[]string{"seed-user", "--email", "another@sentriq.local", "--full-name", "Another QA", "--password-stdin"},
		strings.NewReader(randomCLIInput(t, "repeat")+"\n"),
		&stdout,
		&stderr,
		envLookup,
		func() bool { return false },
		nil,
	)
	if codeRepeat != exitRuntimeErr {
		t.Fatalf("expected repeat seed-user exit %d, got %d", exitRuntimeErr, codeRepeat)
	}

	// Provision additional user via interactive TTY masked prompt simulation.
	stdout.Reset()
	stderr.Reset()
	provInput := randomCLIInput(t, "cli-tty")
	promptCalls := 0
	codeProv := Run(
		context.Background(),
		[]string{"provision-user", "--email", "cli-prov@sentriq.local", "--full-name", "CLI Provisioned QA", "--invited-by", seedOut.UserID},
		nil,
		&stdout,
		&stderr,
		envLookup,
		func() bool { return true },
		func() ([]byte, error) {
			promptCalls++
			return []byte(provInput), nil
		},
	)
	if codeProv != exitOK {
		t.Fatalf("expected provision-user exit 0, got %d (stderr=%s)", codeProv, stderr.String())
	}
	if promptCalls != 2 {
		t.Fatalf("expected 2 interactive TTY prompts (password + confirm), got %d", promptCalls)
	}
	if strings.Contains(stdout.String(), provInput) || strings.Contains(stderr.String(), provInput) {
		t.Fatal("CLI output leaked interactive password")
	}

	var provOut cliOutput
	if err := json.Unmarshal(stdout.Bytes(), &provOut); err != nil {
		t.Fatalf("decode provision JSON output: %v", err)
	}
	if provOut.Role != "qa_engineer" || provOut.AuditEvent != "user.provisioned" {
		t.Fatalf("unexpected provision output: %+v", provOut)
	}
}
