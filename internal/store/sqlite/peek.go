package sqlite

import (
	"database/sql"
	"net/url"
	"os"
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
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", u.String())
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
