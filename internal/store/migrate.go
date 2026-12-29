package store

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// RunMigrations applies *.up.sql files from migs in lexical order, tracking
// applied versions in a schema_migrations table. It is intentionally tiny —
// forward-only, no down migrations — which is all Tessera needs and avoids a
// heavyweight migration dependency. Drivers (sqlite, later postgres) call this
// with their own embedded migration FS.
//
// A migration runs in one transaction with foreign keys enforced (the
// driver sets foreign_keys on every connection), so it cannot turn them
// off. A migration that rebuilds a child table copies its rows into a new
// table whose foreign keys are checked as they arrive; 0034 removes the
// orphans that would have failed that. Rebuilding a parent table this way
// would fire its children's ON DELETE actions when the old table is
// dropped, so a parent is changed in place (ALTER TABLE) instead.
func RunMigrations(ctx context.Context, db *sql.DB, migs fs.FS) error {
	return RunMigrationsWithSteps(ctx, db, migs, nil)
}

// Step is migration work done in Go, in the migration's transaction after
// its SQL, for what SQL alone cannot express (0034 reads foreign_key_check
// and repairs what it reports).
type Step func(ctx context.Context, tx *sql.Tx) error

// RunMigrationsWithSteps is RunMigrations with Go steps keyed by version.
// Every step belongs to a *.up.sql file of the same version, which keeps
// the numbering and the schema_migrations record as for any other
// migration; that file may hold only comments.
func RunMigrationsWithSteps(ctx context.Context, db *sql.DB, migs fs.FS, steps map[string]Step) error {
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	names, err := fs.Glob(migs, "*.up.sql")
	if err != nil {
		return fmt.Errorf("store: glob migrations: %w", err)
	}
	sort.Strings(names)
	for version := range steps {
		if _, err := fs.Stat(migs, version+".up.sql"); err != nil {
			return fmt.Errorf("store: migration step %s has no %s.up.sql", version, version)
		}
	}

	for _, name := range names {
		version := strings.TrimSuffix(name, ".up.sql")

		var exists int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, version,
		).Scan(&exists); err != nil {
			return fmt.Errorf("store: check migration %s: %w", version, err)
		}
		if exists > 0 {
			continue
		}

		body, err := fs.ReadFile(migs, name)
		if err != nil {
			return fmt.Errorf("store: read migration %s: %w", name, err)
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin migration %s: %w", version, err)
		}
		if hasStatements(string(body)) {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: apply migration %s: %w", version, err)
			}
		}
		if step := steps[version]; step != nil {
			if err := step(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: apply migration %s: %w", version, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version) VALUES (?)`, version,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration %s: %w", version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %s: %w", version, err)
		}
	}
	return nil
}

// hasStatements reports whether a migration file holds anything besides
// comments ("--" to the end of the line, or /* ... */) and white space.
func hasStatements(body string) bool {
	for i := 0; i < len(body); {
		switch {
		case strings.HasPrefix(body[i:], "--"):
			end := strings.IndexByte(body[i:], '\n')
			if end < 0 {
				return false
			}
			i += end + 1
		case strings.HasPrefix(body[i:], "/*"):
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				return false // SQLite reads an unterminated comment to the end
			}
			i += 2 + end + 2
		case body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r' || body[i] == '\f' || body[i] == '\v':
			i++
		default:
			return true
		}
	}
	return false
}
