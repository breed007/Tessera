package sqlite

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// The database holds the password hashes and the whole inventory, so no file
// of it may be readable by other local users, whatever the umask of the
// process that opens it. SQLite creates a new database 0644 less the umask
// and gives its -wal, -shm and -journal files the mode of the database, so
// setting the database's own mode before SQLite touches it covers them all.

// newFileMode is the mode a database file Tessera creates gets.
const newFileMode fs.FileMode = 0o600

// otherBits are the permission bits for users outside the owner and group.
const otherBits fs.FileMode = 0o007

// isFilePath reports whether dsn names a file on disk, not an in-memory
// database or a file: URI whose query may ask for something else.
func isFilePath(dsn string) bool {
	return dsn != "" && !strings.HasPrefix(dsn, ":memory:") && !strings.HasPrefix(dsn, "file:")
}

// FilePath returns the file a plain-path DSN names, and false for an
// in-memory database or a file: URI. A plain path may carry a query
// ("tessera.db?_pragma=busy_timeout(5000)"); the driver opens the file
// before the first '?', so this drops the query the same way. Every file
// Tessera keeps beside the database (.restore, .prev, backups) is named from
// this path, not from the DSN.
func FilePath(dsn string) (string, bool) {
	if !isFilePath(dsn) {
		return "", false
	}
	if i := strings.IndexByte(dsn, '?'); i >= 1 {
		dsn = dsn[:i]
	}
	return dsn, true
}

// ownedSiblings are the files beside the database that Tessera writes: its
// SQLite sidecars, the database a restore set aside (and that one's
// sidecars), and a staged restore. They hold the same data, so they get the
// same treatment.
var ownedSiblings = []string{"-wal", "-shm", "-journal", ".prev", ".prev-wal", ".prev-shm", ".restore"}

// restrictDBFiles creates the database at path owner-only if it does not
// exist yet, and removes access for other users from it and the sibling
// files it owns if they exist. Bits the operator already removed stay
// removed: it never grants anything.
func restrictDBFiles(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, newFileMode)
	switch {
	case err == nil:
		if err := f.Close(); err != nil { // SQLite takes an empty file as a new database
			return err
		}
	case errors.Is(err, fs.ErrExist):
		if err := stripOther(path); err != nil {
			return err
		}
	default:
		return err
	}
	for _, sfx := range ownedSiblings {
		// A sibling that is a symbolic link is left alone: whoever can
		// write the directory could point it at any file, and chmod would
		// follow it. SQLite and Tessera create these as plain files.
		if fi, err := os.Lstat(path + sfx); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if err := stripOther(path + sfx); err != nil {
			return err
		}
	}
	return nil
}

// stripOther removes other users' access to the file at path, if it exists.
func stripOther(path string) error {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&otherBits == 0 {
		return nil
	}
	err = os.Chmod(path, fi.Mode().Perm()&^otherBits)
	if errors.Is(err, fs.ErrPermission) {
		// Someone other than the owner (a tool run by hand) cannot change
		// the mode; that is no reason to refuse to open the database.
		return nil
	}
	return err
}
