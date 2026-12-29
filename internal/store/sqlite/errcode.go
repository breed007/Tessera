package sqlite

import "errors"

// SQLite primary result codes Tessera tells apart (sqlite3.h).
const (
	codeError      = 1  // SQL error or missing database: a bad statement
	codeCorrupt    = 11 // the file is malformed
	codeSchema     = 17 // the schema changed
	codeConstraint = 19 // a constraint was violated
	codeMismatch   = 20 // a datatype mismatch
	codeNotADB     = 26 // the file is not a database
)

// resultCode is the primary SQLite result code behind err, or 0 when err
// does not come from SQLite.
func resultCode(err error) int {
	var c interface{ Code() int }
	if errors.As(err, &c) {
		return c.Code() & 0xff
	}
	return 0
}

// isConstraint reports a SQLITE_CONSTRAINT error, of any extended kind.
func isConstraint(err error) bool { return resultCode(err) == codeConstraint }

// IsPermanent reports whether err is a SQLite error that retrying cannot
// fix: a bad statement or schema (a migration that cannot apply), a
// constraint, a datatype mismatch, or a file that is malformed or is not a
// database. A full disk, a read-only file, a busy or locked database, an
// I/O error or an interrupted statement are not: they can clear up.
func IsPermanent(err error) bool {
	switch resultCode(err) {
	case codeError, codeCorrupt, codeSchema, codeConstraint, codeMismatch, codeNotADB:
		return true
	}
	return false
}

// Primary result codes callers tell apart when they explain a failure.
const (
	CodePerm     = 3
	CodeBusy     = 5
	CodeLocked   = 6
	CodeReadOnly = 8
	CodeIOErr    = 10
	CodeCorrupt  = codeCorrupt
	CodeFull     = 13
	CodeCantOpen = 14
	CodeNotADB   = codeNotADB
)

// ResultCode is the primary SQLite result code behind err, or 0 when err
// does not come from SQLite.
func ResultCode(err error) int { return resultCode(err) }
