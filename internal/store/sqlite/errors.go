package sqlite

import (
	"errors"

	msqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// CannotOpen reports whether err is SQLite's "unable to open database
// file" (SQLITE_CANTOPEN, or one of its extended codes): the file or its
// directory is missing or out of reach for the account running the
// command, which no migration would fix.
func CannotOpen(err error) bool {
	var e *msqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqlite3.SQLITE_CANTOPEN
}

// ReadOnly reports whether err is SQLite's "attempt to write a readonly
// database" (SQLITE_READONLY, or one of its extended codes such as
// SQLITE_READONLY_DIRECTORY): the account can read the database but not
// write it, its directory or the files SQLite keeps beside it.
func ReadOnly(err error) bool {
	var e *msqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqlite3.SQLITE_READONLY
}
