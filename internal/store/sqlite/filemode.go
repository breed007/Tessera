package sqlite

import (
	"errors"
	"fmt"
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

// DatabaseFile returns the database file a DSN names, and false for an
// in-memory database. It is the one place a DSN becomes a path: the data
// directory lock, the secret key, backups, restores and error messages all
// use it. It accepts
//
//   - a plain path, absolute or relative to the working directory, with or
//     without a query ("tessera.db?_pragma=busy_timeout(5000)");
//   - a file: URI, absolute ("file:/var/lib/tessera/tessera.db",
//     "file:///var/lib/tessera/tessera.db", "file://localhost/...") or
//     relative ("file:data/tessera.db"), with or without a query, its path
//     percent-decoded as SQLite decodes it.
//
// An in-memory database (":memory:", "file::memory:", "file:x?mode=memory",
// "file:/x?vfs=memdb") names no file. Nor does a DSN CheckDSN refuses;
// callers check it first (Open does), so that is never mistaken for an
// in-memory one.
func DatabaseFile(dsn string) (string, bool) {
	if p, ok := FilePath(dsn); ok {
		return p, true
	}
	u, err := parseFileURI(dsn)
	if err != nil || u.memory() || u.path == "" || u.path == "/" || strings.HasPrefix(u.path, ":memory:") {
		return "", false
	}
	return u.path, true
}

// CheckDSN refuses a file: URI that SQLite would read differently from
// DatabaseFile, so the lock, the file modes and the database could land in
// different places: a fragment (#), a percent sign that does not start a
// two-digit hex escape, an escaped NUL, a mode or vfs given twice (SQLite
// takes the last, a reader of the URI the first) or with no value, a host
// other than localhost, or a mode SQLite does not know. A plain path or ":memory:" is
// not a URI and passes.
func CheckDSN(dsn string) error {
	_, err := parseFileURI(dsn)
	if errors.Is(err, errNotURI) {
		return nil
	}
	return err
}

// parsedURI is a parsed file: URI DSN.
type parsedURI struct {
	path   string            // percent-decoded, "" for file::memory: and the like
	params map[string]string // percent-decoded query, for mode and vfs
}

func (u parsedURI) memory() bool { return u.params["mode"] == "memory" || u.params["vfs"] == "memdb" }

var errNotURI = errors.New("not a file: URI")

// parseFileURI reads a file: URI the way SQLite's sqlite3ParseUri does,
// and refuses what CheckDSN describes.
func parseFileURI(dsn string) (parsedURI, error) {
	rest, ok := strings.CutPrefix(dsn, "file:")
	if !ok {
		return parsedURI{}, errNotURI
	}
	// The message says what to change and never repeats the DSN, whose
	// query could carry something private. Where 2.1.2 opened the DSN, the
	// change keeps the file SQLite opened then, so an upgrade does not
	// start on a new, empty database beside the old one.
	bad := func(why string) (parsedURI, error) {
		return parsedURI{}, fmt.Errorf("storage.dsn in the config file is a file: URI that %s, or use a plain path such as /var/lib/tessera/tessera.db", why)
	}
	if strings.Contains(rest, "#") {
		return bad("has a #; remove the # and everything after it, because SQLite ignored them (file:t.db#x opened t.db)")
	}
	rest, query, _ := strings.Cut(rest, "?")
	if a, ok := strings.CutPrefix(rest, "//"); ok {
		host, path, _ := strings.Cut(a, "/")
		if host != "" && host != "localhost" {
			return bad("names a host other than localhost, which SQLite refuses; write file:///path or file://localhost/path")
		}
		rest = "/" + path
	}
	path, err := uriUnescape(rest)
	switch {
	case errors.Is(err, errBadEscape):
		return bad("has a % in its path not followed by two hex digits; write that % as %25, because SQLite read it as a literal % (file:x%zz.db opened x%zz.db)")
	case errors.Is(err, errEscapedNUL):
		return bad("has an escaped NUL (%00) in its path; end the path where the %00 was, because SQLite used the name up to it (file:t%00x.db opened t)")
	}
	u := parsedURI{path: path, params: map[string]string{}}
	if query == "" {
		return u, nil
	}
	for _, kv := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if k, err = uriUnescape(k); err == nil {
			v, err = uriUnescape(v)
		}
		switch {
		case errors.Is(err, errBadEscape):
			return bad("has a % in its query not followed by two hex digits; write a literal % as %25")
		case errors.Is(err, errEscapedNUL):
			return bad("has an escaped NUL (%00) in its query; remove the %00 and the rest of that name or value, up to the next = or &, because SQLite ignored them")
		}
		if k == "mode" || k == "vfs" {
			if _, dup := u.params[k]; dup {
				return bad("gives " + k + "= more than once; keep only the last one, which is the one SQLite used")
			}
			if v == "" {
				return bad("gives " + k + "= with no value; give one or remove it")
			}
		}
		u.params[k] = v
	}
	switch u.params["mode"] {
	case "", "ro", "rw", "rwc", "memory":
	default:
		return bad("asks for a mode SQLite does not know; use mode=ro, rw, rwc or memory")
	}
	return u, nil
}

var (
	errBadEscape  = errors.New("a % not followed by two hex digits")
	errEscapedNUL = errors.New("an escaped NUL (%00)")
)

// uriUnescape decodes %HH escapes as SQLite does. SQLite copies a % that
// does not start two hex digits as it is, where a URL reader would refuse
// or decode it; such a % is refused so both agree. So is an escaped NUL,
// which SQLite treats as the end of the name.
func uriUnescape(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
			return "", errBadEscape
		}
		c := unhex(s[i+1])<<4 | unhex(s[i+2])
		if c == 0 {
			return "", errEscapedNUL
		}
		b.WriteByte(c)
		i += 2
	}
	return b.String(), nil
}

func isHex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' }

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// uriMode is the mode= a file: URI asks for ("ro", "rw", "rwc"), or "" for
// a plain path or a URI that does not say, which SQLite opens as rwc.
func uriMode(dsn string) string {
	u, err := parseFileURI(dsn)
	if err != nil {
		return ""
	}
	return u.params["mode"]
}

// ownedSiblings are the files beside the database that Tessera writes: its
// SQLite sidecars, the database a restore set aside (and that one's
// sidecars), and a staged restore. They hold the same data, so they get the
// same treatment.
var ownedSiblings = []string{"-wal", "-shm", "-journal", ".prev", ".prev-wal", ".prev-shm", ".restore"}

// restrictDBFiles creates the database at path owner-only if it does not
// exist yet (when create is set), and removes access for other users from
// it and the sibling files it owns if they exist. Bits the operator already
// removed stay removed: it never grants anything.
func restrictDBFiles(path string, create bool) error {
	err := fs.ErrExist
	if create {
		var f *os.File
		if f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, newFileMode); err == nil {
			err = f.Close() // SQLite takes an empty file as a new database
			if err != nil {
				return err
			}
		}
	}
	switch {
	case err == nil:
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
