// Package migrations embeds versioned SQL migration files for pressly/goose.
package migrations

import "embed"

// FS holds all SQL migration files under db/migrations.
//
//go:embed *.sql
var FS embed.FS
