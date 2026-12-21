package database

import (
	"context"
	"errors"
	"testing"

	"github.com/sentriq/sentriq/db/migrations"
)

func TestOpenRejectsEmptyDSN(t *testing.T) {
	_, err := Open(context.Background(), "   ")
	if !errors.Is(err, ErrEmptyDSN) {
		t.Fatalf("expected ErrEmptyDSN, got %v", err)
	}
}

func TestRunMigrationRejectsUnsupportedCommand(t *testing.T) {
	err := RunMigration(context.Background(), "postgres://unused", Command("drop-all"))
	if err == nil {
		t.Fatal("expected error for unsupported command")
	}
}

func TestEmbeddedMigrationsExist(t *testing.T) {
	entries, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatalf("read embedded migrations dir: %v", err)
	}
	if len(entries) < 2 {
		t.Fatalf("expected at least 2 embedded migration files, got %d", len(entries))
	}
}
