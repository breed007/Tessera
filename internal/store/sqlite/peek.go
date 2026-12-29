package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"
)

// PeekSetting reads one row of the settings table from the database at
// path without changing anything: no file is created, no pragma is set and
// no migration runs. It reports false for a missing file, a database
// without a settings table, or a missing row.
//
// The database is opened immutable, so SQLite takes no locks and creates no
// WAL index. That is safe only while nothing else writes the file; the
// daemon calls it while holding the lock on its data directory. An
// immutable read also skips the write-ahead log, so a value saved just before
// an unclean stop may read as the one before it; callers treat the result as
// a best guess.
func PeekSetting(path, key string) (string, bool) {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	db, err := sql.Open("sqlite", fileURI(path, "mode=ro&immutable=1"))
	if err != nil {
		return "", false
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v); err != nil {
		return "", false
	}
	return v, true
}

func fileURI(path, query string) string {
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: query}
	return u.String()
}

// ErrOlderSchema means a database lacks migrations this build has: it was
// last opened by an older build and has not been migrated yet.
var ErrOlderSchema = errors.New("not yet migrated to this version of Tessera")

// OpenReadOnly opens an existing database for reading only, beside a
// daemon that may be writing it: no file is created, nothing is migrated
// and every write is refused (query_only). It is for tools such as
// `tessera fixture` that read a live install.
func OpenReadOnly(path string) (*Store, error) {
	if fi, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("sqlite: %s: %w", path, err)
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sqlite: %s is not a file", path)
	}
	// Opening a WAL database read-only creates its -wal and -shm files when
	// they are missing, and leaves them behind owned by whoever ran the tool;
	// a root-owned -shm then stops the daemon's user opening the database.
	// With no -wal file nothing is writing it (a daemon always has one
	// open), so open it immutable, which creates nothing. With one, the
	// files exist already and an ordinary read-only open reuses them.
	query := "mode=ro"
	if _, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) {
		query = "mode=ro&immutable=1"
	}
	// busy_timeout goes in the URI so the driver sets it first on every
	// connection, before anything that could meet the daemon's lock.
	db, err := sql.Open("sqlite", fileURI(path, query+"&_pragma="+busyTimeoutPragma))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %q: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	for _, p := range []string{"PRAGMA query_only = ON"} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite: %s: %w", p, err)
		}
	}
	return &Store{db: db}, nil
}

// CheckSchemaIsCurrent reports whether the database records exactly the
// migrations this build has: ErrNewerSchema when it records one this build
// does not know, ErrOlderSchema when it lacks one, ErrNotTessera when it is
// not a Tessera database. Read-only.
func (s *Store) CheckSchemaIsCurrent(ctx context.Context) error {
	_, unknown, err := s.InspectSchema(ctx)
	if err != nil {
		return err
	}
	if len(unknown) > 0 {
		return fmt.Errorf("%w (it records migrations this version does not know: %s)", ErrNewerSchema, strings.Join(unknown, ", "))
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.up.sql")
	if err != nil {
		return err
	}
	var missing []string
	for _, n := range names {
		v := strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".up.sql")
		var one int
		err := s.db.QueryRowContext(ctx, `SELECT 1 FROM schema_migrations WHERE version = ?`, v).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			missing = append(missing, v)
		} else if err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w (missing: %s)", ErrOlderSchema, strings.Join(missing, ", "))
	}
	return nil
}
