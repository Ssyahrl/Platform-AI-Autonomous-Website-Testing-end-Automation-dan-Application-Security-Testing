// Package database provides PostgreSQL connection and Goose migration management.
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // Register pgx stdlib driver for database/sql and goose.
	"github.com/pressly/goose/v3"

	"github.com/sentriq/sentriq/db/migrations"
)

const defaultConnectTimeout = 10 * time.Second

// Command defines a supported database migration action.
type Command string

const (
	// CommandUp applies all available migrations.
	CommandUp Command = "up"
	// CommandDown rolls back a single migration step.
	CommandDown Command = "down"
	// CommandStatus prints the status of all migrations.
	CommandStatus Command = "status"
	// CommandVersion prints the current schema version.
	CommandVersion Command = "version"
)

// ErrEmptyDSN indicates no PostgreSQL connection string was provided.
var ErrEmptyDSN = errors.New("database DSN is required (set SENTRIQ_DB_DSN)")

// Open validates the DSN, opens a PostgreSQL connection pool via pgx, and verifies connectivity.
func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, ErrEmptyDSN
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres connection: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, defaultConnectTimeout)
	defer cancel()

	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	return db, nil
}

// RunMigration executes a Goose migration command against the embedded SQL migration FS.
func RunMigration(ctx context.Context, dsn string, cmd Command) error {
	return RunMigrationWithFS(ctx, dsn, cmd, migrations.FS, ".")
}

// RunMigrationWithFS executes a Goose migration command using a custom filesystem and directory.
func RunMigrationWithFS(ctx context.Context, dsn string, cmd Command, migrationFS fs.FS, dir string) error {
	switch cmd {
	case CommandUp, CommandDown, CommandStatus, CommandVersion:
	default:
		return fmt.Errorf("unsupported migration command %q (allowed: up, down, status, version)", cmd)
	}

	db, err := Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() {
		_ = db.Close()
	}()

	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrationFS, goose.WithVerbose(true))
	if err != nil {
		return fmt.Errorf("init goose provider (%s): %w", dir, err)
	}

	switch cmd {
	case CommandUp:
		results, err := provider.Up(ctx)
		if err != nil {
			return fmt.Errorf("goose up: %w", err)
		}
		for _, r := range results {
			fmt.Printf("applied %s (%s)\n", r.Source.Path, r.Duration)
		}
	case CommandDown:
		res, err := provider.Down(ctx)
		if err != nil {
			return fmt.Errorf("goose down: %w", err)
		}
		if res != nil {
			fmt.Printf("rolled back %s (%s)\n", res.Source.Path, res.Duration)
		}
	case CommandStatus:
		statuses, err := provider.Status(ctx)
		if err != nil {
			return fmt.Errorf("goose status: %w", err)
		}
		for _, st := range statuses {
			appliedAt := "pending"
			if st.State == goose.StateApplied {
				appliedAt = st.AppliedAt.Format(time.RFC3339)
			}
			fmt.Printf("%-8s %-40s %s\n", st.State, st.Source.Path, appliedAt)
		}
	case CommandVersion:
		ver, err := provider.GetDBVersion(ctx)
		if err != nil {
			return fmt.Errorf("goose version: %w", err)
		}
		fmt.Printf("current db version: %d\n", ver)
	}

	return nil
}

// RunMigrationDownTo rolls back applied migrations down to targetVersion using embedded SQL migrations.
func RunMigrationDownTo(ctx context.Context, dsn string, targetVersion int64) error {
	db, err := Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() {
		_ = db.Close()
	}()

	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithVerbose(true))
	if err != nil {
		return fmt.Errorf("init goose provider: %w", err)
	}
	if _, err := provider.DownTo(ctx, targetVersion); err != nil {
		return fmt.Errorf("goose down-to %d: %w", targetVersion, err)
	}
	return nil
}
