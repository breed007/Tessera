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

// restrictDBFiles creates the database at path owner-only if it does not
// exist yet, and removes access for other users from it and its sidecar
// files if it does. Bits the operator already removed stay removed: it never
// grants anything.
func restrictDBFiles(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, newFileMode)
	switch {
	case err == nil:
		return f.Close() // SQLite takes an empty file as a new database
	case !errors.Is(err, fs.ErrExist):
		return err
	}
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if err := stripOther(p); err != nil {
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
